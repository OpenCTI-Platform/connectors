"""Fetch each configured CSIS CDF feed and stream it to OpenCTI in bundles."""

from collections.abc import Generator
from datetime import datetime, timedelta, timezone

from connector.converter import Converter
from connector.snapshot import Snapshot, SnapshotStore, row_fingerprint, row_key
from connectors_sdk import BaseDataProcessor
from connectors_sdk.models import BaseIdentifiedObject
from csis_client import CSISClient, CSISIndicatorRow
from pydantic import ValidationError

# Objects per bundle; bounds memory and bundle size (~44k rows on 'advanced').
BATCH_SIZE = 5000

Feed = tuple[str, list[dict]]


class FeedProcessor(BaseDataProcessor):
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
        """Yield `(feed_type, rows)`; a failing feed is logged and skipped."""
        for feed_type in self.feed_types:
            self.logger.info("Fetching CSIS feed.", meta={"feed_type": feed_type})
            try:
                rows = self.client.fetch_feed(feed_type)
            except Exception as err:  # noqa: BLE001
                self.logger.error(
                    "Failed to fetch CSIS feed.",
                    meta={"feed_type": feed_type, "error": str(err)},
                )
                continue
            yield feed_type, rows

    def transform(
        self, data: Generator[Feed, None, None]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        for feed_type, rows in data:
            self.work_name = f"CSIS Cyber Data Feed - {feed_type}"
            yield from self._batches(feed_type, rows)

    def _previous(self, feed_type: str, now: datetime) -> Snapshot | None:
        """Last run's snapshot to diff against, or None when a full import is due."""
        if self.snapshots is None:
            return None
        try:
            previous = self.snapshots.load(feed_type)
        except (OSError, ValueError, KeyError, TypeError) as err:
            self.logger.warning(
                "Unreadable CSIS feed snapshot, sending the full feed.",
                meta={"feed_type": feed_type, "error": str(err)},
            )
            return None
        if previous is None:
            self.logger.info(
                "No previous CSIS feed snapshot, sending the full feed.",
                meta={"feed_type": feed_type},
            )
            return None
        if now - previous.full_sync_at >= self.full_sync_period:
            self.logger.info(
                "Periodic full sync due, sending the full feed.",
                meta={
                    "feed_type": feed_type,
                    "last_full_sync": previous.full_sync_at.isoformat(),
                },
            )
            return None
        return previous

    def _save(self, feed_type: str, snapshot: Snapshot) -> None:
        # A failed write costs a full import next run, so don't fail this one.
        if self.snapshots is None:
            return
        try:
            self.snapshots.save(feed_type, snapshot)
        except OSError as err:
            self.logger.warning(
                "Could not save CSIS feed snapshot; the next run sends the full feed.",
                meta={"feed_type": feed_type, "error": str(err)},
            )

    def _batches(
        self, feed_type: str, rows: list[dict]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        # Keyed by id: dedupes shared malware/intrusion sets within a bundle while
        # keeping every bundle self-contained (no refs to objects in other bundles).
        batch: dict[str, BaseIdentifiedObject] = {}
        processed = skipped = 0
        now = datetime.now(timezone.utc)
        previous = self._previous(feed_type, now)
        sent_before = set(previous.rows.values()) if previous else set()
        current: dict[str, str] = {}
        counts = {"new": 0, "changed": 0, "unchanged": 0}

        for raw_row in rows:
            try:
                row = CSISIndicatorRow.model_validate(
                    {**raw_row, "feed_type": feed_type}
                )
            except ValidationError as err:
                skipped += 1
                self.logger.warning(
                    "Skipping malformed CSIS row.",
                    meta={"feed_type": feed_type, "error": str(err)},
                )
                continue
            if row.confidence_score < self.min_confidence_score:
                continue
            processed += 1

            key, fingerprint = row_key(row), row_fingerprint(row)
            current[key] = fingerprint
            if previous is not None:
                if fingerprint in sent_before:
                    counts["unchanged"] += 1
                    continue
                counts["changed" if key in previous.rows else "new"] += 1

            batch.update((obj.id, obj) for obj in self.converter.from_row(row))
            if len(batch) >= BATCH_SIZE:
                yield self.converter.bootstrap_objects + list(batch.values())
                batch = {}

        if batch:
            yield self.converter.bootstrap_objects + list(batch.values())

        # Reached only once every bundle above has been handed to send()
        self._save(
            feed_type,
            Snapshot(
                rows=current,
                full_sync_at=previous.full_sync_at if previous else now,
            ),
        )

        meta = {"feed_type": feed_type, "processed": processed, "skipped": skipped}
        if previous is None:
            meta["mode"] = "full"
        else:
            meta |= {
                "mode": "changes only",
                **counts,
                "removed": len(previous.rows.keys() - current.keys()),
            }
        self.logger.info("CSIS feed processed.", meta=meta)
