"""Fetch each configured CSIS CDF feed and stream it to OpenCTI in bundles."""

import json
import zlib
from collections.abc import Generator
from datetime import datetime, timedelta, timezone

from connector.converter import Converter
from connector.descriptions import merge_section, stored_descriptions
from connector.settings import ConnectorSettings
from connector.snapshot import FeedDiff, Snapshot, SnapshotStore
from connectors_sdk import (
    BaseDataProcessor,
    ExternalImportConnectorState,
    ProviderApiError,
)
from connectors_sdk.models import (
    BaseIdentifiedObject,
    DomainName,
    Indicator,
    IPV4Address,
    IPV6Address,
)
from csis_client import CSISClient, CSISIndicatorRow
from pycti import OpenCTIConnectorHelper

# Objects per bundle; bounds memory and bundle size (~44k rows on 'advanced').
BATCH_SIZE = 5000

# Objects whose description carries the CSIS section
DESCRIBED_TYPES = (Indicator, DomainName, IPV4Address, IPV6Address)

# (feed type, NDJSON lines)
Feed = tuple[str, list[str]]


class FeedProcessor(BaseDataProcessor[ConnectorSettings]):
    work_name = "CSIS Cyber Data Feed"

    def __init__(
        self,
        client: CSISClient,
        converter: Converter,
        feed_types: list[str],
        min_confidence_score: int = 0,
        snapshots: SnapshotStore | None = None,
        full_sync_period: timedelta = timedelta(0),
    ) -> None:
        self.client = client
        self.converter = converter
        self.feed_types = feed_types
        self.min_confidence_score = min_confidence_score
        # None: every run sends the whole feed
        self.snapshots = snapshots
        self.full_sync_period = full_sync_period
        self._fetch_errors: list[ProviderApiError] = []

    def inject_dependencies(
        self,
        settings: ConnectorSettings,
        helper: OpenCTIConnectorHelper,
        state: ExternalImportConnectorState,
    ) -> None:
        """Base wiring, plus the API client used to read stored descriptions."""
        super().inject_dependencies(settings, helper, state)
        self.api = helper.api

    def collect(self) -> Generator[Feed, None, None]:
        """Yield `(feed_type, lines)`; a feed that fails to download is skipped
        and its error re-raised by `transform()` once the other feeds are sent."""
        self._fetch_errors = []
        for feed_type in self.feed_types:
            self.logger.info("Fetching CSIS feed", meta={"feed_type": feed_type})
            try:
                rows = self.client.fetch_feed(feed_type)
            except ProviderApiError as err:
                self.logger.warning(
                    "CSIS feed download failed, skipping it",
                    meta={"feed_type": feed_type, "code": err.code, "error": str(err)},
                )
                self._fetch_errors.append(err)
                continue
            yield feed_type, rows

    def transform(
        self, data: Generator[Feed, None, None]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Bundles per feed; then fails the run if any feed failed to download.

        Raising marks the run failed with the error's code (and the current
        work, if any bundle was sent) instead of reporting a partial import
        as a success.
        """
        for feed_type, lines in data:
            self.work_name = f"CSIS Cyber Data Feed - {feed_type}"
            yield from self._batches(feed_type, lines)
        if self._fetch_errors:
            raise self._fetch_errors[0]

    def _batches(
        self, feed_type: str, lines: list[str]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Bundles of the rows to send; saves the snapshot after the last one.

        Code after the last `yield` runs only once `send()` has taken every
        bundle, so a failed send leaves the previous snapshot in place.
        """
        now = datetime.now(timezone.utc)
        diff = FeedDiff(self._previous(feed_type, now))
        # Keyed by id: dedupes shared malware/intrusion sets within a bundle while
        # keeping every bundle self-contained (no refs to objects in other bundles).
        batch: dict[str, BaseIdentifiedObject] = {}
        processed = skipped = 0

        for line in lines:
            row = self._parse_row(feed_type, line)
            if row is None:
                skipped += 1
                continue
            if row.confidence_score < self.min_confidence_score:
                continue
            processed += 1
            if not diff.should_send(row):
                continue
            objects = self._convert(feed_type, row)
            if objects is None:
                # Not in the snapshot: retried next run
                diff.discard(row)
                skipped += 1
                continue
            batch.update((obj.id, obj) for obj in objects)
            if len(batch) >= BATCH_SIZE:
                yield self._bundle(batch)
                batch = {}

        if batch:
            yield self._bundle(batch)

        self._save(feed_type, diff.snapshot(now))
        self.logger.info(
            "CSIS feed processed",
            meta={
                "feed_type": feed_type,
                "processed": processed,
                "skipped": skipped,
                **diff.summary(),
            },
        )

    def _bundle(
        self, batch: dict[str, BaseIdentifiedObject]
    ) -> list[BaseIdentifiedObject]:
        """Author, marking and the batch, with each description merged into the
        one stored in OpenCTI so text from other sources is kept."""
        described = [
            obj
            for obj in batch.values()
            if isinstance(obj, DESCRIBED_TYPES) and obj.description
        ]
        stored = stored_descriptions(self.api, described)
        for obj in described:
            obj.description = merge_section(stored.get(obj.id), obj.description)
        return self.converter.bootstrap_objects + list(batch.values())

    def _parse_row(self, feed_type: str, line: str) -> CSISIndicatorRow | None:
        """Validated row, or None (logged) if the line is not a valid JSON row."""
        try:
            raw_row = json.loads(line)
            return CSISIndicatorRow.model_validate({**raw_row, "feed_type": feed_type})
        except (ValueError, TypeError) as err:
            # ValueError: bad JSON or pydantic ValidationError; TypeError: not an object
            self.logger.warning(
                "Skipping malformed CSIS row",
                meta={"feed_type": feed_type, "error": str(err)},
            )
            return None

    def _convert(
        self, feed_type: str, row: CSISIndicatorRow
    ) -> list[BaseIdentifiedObject] | None:
        """The row's objects, or None (logged) if an SDK model rejects a value."""
        try:
            return self.converter.from_row(row)
        except ValueError as err:
            # pydantic ValidationError from an SDK model, e.g. an invalid domain
            self.logger.warning(
                "Skipping CSIS row that failed conversion",
                meta={"feed_type": feed_type, "value": row.value, "error": str(err)},
            )
            return None

    def _previous(self, feed_type: str, now: datetime) -> Snapshot | None:
        """Last run's snapshot to diff against; None when a full sync is due."""
        if self.snapshots is None:
            return None
        try:
            previous = self.snapshots.load(feed_type)
        except (OSError, EOFError, zlib.error, ValueError, KeyError, TypeError) as err:
            self.logger.warning(
                "Unreadable CSIS feed snapshot, sending the full feed",
                meta={"feed_type": feed_type, "error": str(err)},
            )
            return None
        if previous is None:
            self.logger.info(
                "No CSIS feed snapshot, sending the full feed",
                meta={"feed_type": feed_type},
            )
            return None
        if now - previous.full_sync_at >= self.full_sync_period:
            self.logger.info(
                "CSIS full sync due, sending the full feed",
                meta={
                    "feed_type": feed_type,
                    "last_full_sync": previous.full_sync_at.isoformat(),
                },
            )
            return None
        return previous

    def _save(self, feed_type: str, snapshot: Snapshot) -> None:
        """Persist the snapshot; a write failure only costs a full sync next run."""
        if self.snapshots is None:
            return
        try:
            self.snapshots.save(feed_type, snapshot)
        except OSError as err:
            self.logger.warning(
                "Could not save CSIS feed snapshot, next run sends the full feed",
                meta={"feed_type": feed_type, "error": str(err)},
            )
