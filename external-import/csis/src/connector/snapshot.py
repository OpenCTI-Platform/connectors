"""Per-feed row fingerprints from the last run, kept in a local file.

Lets a run send only rows that are new or changed since the previous run.
A missing or unreadable file means a full import, so losing it (e.g. the
container being replaced) costs one full run, never data.
"""

import gzip
import hashlib
import json
import os
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from csis_client import CSISIndicatorRow

# Bump when the file layout or the converter's output changes, so existing
# snapshots are discarded and the next run sends everything again.
FORMAT_VERSION = 1


def row_key(row: CSISIndicatorRow) -> str:
    """Hash of the IOC identity (kind + value)."""
    return _digest(f"{row.kind}\n{row.value}")


def row_fingerprint(row: CSISIndicatorRow) -> str:
    """Hash of every row field that reaches OpenCTI."""
    return _digest(json.dumps(row.model_dump(mode="json"), sort_keys=True))


def _digest(text: str) -> str:
    return hashlib.blake2b(text.encode("utf-8"), digest_size=8).hexdigest()


@dataclass
class Snapshot:
    """Row key -> row fingerprint for one feed, and when it was last fully sent."""

    rows: dict[str, str]
    full_sync_at: datetime


class SnapshotStore:
    """Reads and writes `<cache_dir>/<namespace>/<feed_type>.json.gz`.

    `namespace` (the connector id) keeps instances sharing a cache directory
    apart. `settings_key` covers what the snapshot is only valid for: the
    target platform and the settings that change the objects built from a
    row (e.g. the TLP marking); a snapshot written under another key is ignored.
    """

    def __init__(self, cache_dir: str, namespace: str, settings_key: str) -> None:
        self.cache_dir = Path(cache_dir) / namespace
        self.settings_key = settings_key

    def _path(self, feed_type: str) -> Path:
        return self.cache_dir / f"{feed_type}.json.gz"

    def load(self, feed_type: str) -> Snapshot | None:
        """The feed's snapshot; None if absent or written under other settings.

        Raises OSError, EOFError, zlib.error, ValueError, KeyError or TypeError
        on a corrupt file.
        """
        path = self._path(feed_type)
        if not path.exists():
            return None
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            data = json.load(handle)
        if (
            data.get("version") != FORMAT_VERSION
            or data.get("settings_key") != self.settings_key
        ):
            return None
        return Snapshot(
            rows=dict(data["rows"]),
            full_sync_at=datetime.fromisoformat(data["full_sync_at"]),
        )

    def save(self, feed_type: str, snapshot: Snapshot) -> None:
        """Write atomically: a crash mid-write leaves the previous file intact."""
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        path = self._path(feed_type)
        tmp = path.with_suffix(".tmp")
        with gzip.open(tmp, "wt", encoding="utf-8") as handle:
            json.dump(
                {
                    "version": FORMAT_VERSION,
                    "settings_key": self.settings_key,
                    "full_sync_at": snapshot.full_sync_at.isoformat(),
                    "rows": snapshot.rows,
                },
                handle,
            )
        os.replace(tmp, path)


class FeedDiff:
    """Compares one run's rows with the previous snapshot of the feed.

    With no previous snapshot every row is sent (full sync).
    """

    def __init__(self, previous: Snapshot | None) -> None:
        self.previous = previous
        self._sent_before = set(previous.rows.values()) if previous else set()
        self.rows: dict[str, str] = {}
        self.counts: Counter[str] = Counter()

    def should_send(self, row: CSISIndicatorRow) -> bool:
        """Record the row; True if it is new or changed (or on a full sync)."""
        key, fingerprint = row_key(row), row_fingerprint(row)
        self.rows[key] = fingerprint
        if self.previous is None:
            return True
        if fingerprint in self._sent_before:
            self.counts["unchanged"] += 1
            return False
        self.counts["changed" if key in self.previous.rows else "new"] += 1
        return True

    def discard(self, row: CSISIndicatorRow) -> None:
        """Drop a row recorded by `should_send()` that was not sent."""
        self.rows.pop(row_key(row), None)

    def snapshot(self, now: datetime) -> Snapshot:
        """This run's rows; a full sync restarts the full-sync clock."""
        return Snapshot(
            rows=self.rows,
            full_sync_at=self.previous.full_sync_at if self.previous else now,
        )

    def summary(self) -> dict[str, str | int]:
        """Log fields: mode, plus new/changed/unchanged/removed on a diff run."""
        if self.previous is None:
            return {"mode": "full"}
        return {
            "mode": "changes only",
            "new": self.counts["new"],
            "changed": self.counts["changed"],
            "unchanged": self.counts["unchanged"],
            "removed": len(self.previous.rows.keys() - self.rows.keys()),
        }
