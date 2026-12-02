"""Fetch each configured CSIS CDF feed and stream it to OpenCTI in bundles."""

from collections.abc import Generator
from datetime import datetime, timedelta, timezone

from connector.converter import Converter
from connector.settings import ConnectorSettings
from connector.snapshot import FeedDiff, Snapshot, SnapshotStore
from connectors_sdk import BaseDataProcessor, ProviderApiError
from connectors_sdk.models import BaseIdentifiedObject
from csis_client import CSISClient, CSISIndicatorRow
from pydantic import ValidationError

# Objects per bundle; bounds memory and bundle size (~44k rows on 'advanced').
BATCH_SIZE = 5000

Feed = tuple[str, list[dict]]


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

    def collect(self) -> Generator[Feed, None, None]:
        """Yield `(feed_type, rows)`; a feed that fails to download is skipped."""
        for feed_type in self.feed_types:
            self.logger.info("Fetching CSIS feed", meta={"feed_type": feed_type})
            try:
                rows = self.client.fetch_feed(feed_type)
            except ProviderApiError as err:
                self.logger.warning(
                    "CSIS feed download failed, skipping it",
                    meta={"feed_type": feed_type, "code": err.code, "error": str(err)},
                )
                continue
            yield feed_type, rows

    def transform(
        self, data: Generator[Feed, None, None]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        for feed_type, rows in data:
            self.work_name = f"CSIS Cyber Data Feed - {feed_type}"
            yield from self._batches(feed_type, rows)

    def _batches(
        self, feed_type: str, raw_rows: list[dict]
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

        for raw_row in raw_rows:
            row = self._parse_row(feed_type, raw_row)
            if row is None:
                skipped += 1
                continue
            if row.confidence_score < self.min_confidence_score:
                continue
            processed += 1
            if not diff.should_send(row):
                continue
            batch.update((obj.id, obj) for obj in self.converter.from_row(row))
            if len(batch) >= BATCH_SIZE:
                yield self.converter.bootstrap_objects + list(batch.values())
                batch = {}

        if batch:
            yield self.converter.bootstrap_objects + list(batch.values())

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

    def _parse_row(self, feed_type: str, raw_row: dict) -> CSISIndicatorRow | None:
        """Validated row, or None (logged) if malformed."""
        try:
            return CSISIndicatorRow.model_validate({**raw_row, "feed_type": feed_type})
        except ValidationError as err:
            self.logger.warning(
                "Skipping malformed CSIS row",
                meta={"feed_type": feed_type, "error": str(err)},
            )
            return None

    def _previous(self, feed_type: str, now: datetime) -> Snapshot | None:
        """Last run's snapshot to diff against; None when a full sync is due."""
        if self.snapshots is None:
            return None
        try:
            previous = self.snapshots.load(feed_type)
        except (OSError, EOFError, ValueError, KeyError, TypeError) as err:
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
