"""Per-feed row fingerprints from the last run, kept in a local file.

Lets a run send only rows that are new or changed since the previous run.
A missing or unreadable file means a full import, so losing it (e.g. the
container being replaced) costs one full run, never data.
"""

import gzip
import hashlib
import json
import os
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
    """Reads and writes `<cache_dir>/<feed_type>.json.gz`.

    `settings_key` covers the settings that change the objects built from a
    row (e.g. the TLP marking); a snapshot written under other settings is
    ignored.
    """

    def __init__(self, cache_dir: str, settings_key: str) -> None:
        self.cache_dir = Path(cache_dir)
        self.settings_key = settings_key

    def _path(self, feed_type: str) -> Path:
        return self.cache_dir / f"{feed_type}.json.gz"

    def load(self, feed_type: str) -> Snapshot | None:
        """The feed's snapshot, or None if absent, unreadable or for other settings.

        Raises OSError/ValueError only for unexpected read failures; a missing
        file is None.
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
