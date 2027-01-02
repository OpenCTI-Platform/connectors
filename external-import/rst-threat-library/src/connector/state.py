"""Persisted connector state.

One checkpoint per object type. It is the newest ``modified`` date imported by
the last successful run. The state is saved by the SDK after all processors
succeeded. Processors never save it.
"""

from datetime import datetime, timezone

from connectors_sdk import ExternalImportConnectorState
from pydantic import Field


class ConnectorState(ExternalImportConnectorState):
    """Checkpoints used to resume imports across connector runs."""

    intrusion_sets_last_modified: datetime | None = None
    malware_last_modified: datetime | None = None
    tools_last_modified: datetime | None = None
    campaigns_last_modified: datetime | None = None

    # Used only when merge_split is enabled, by object type.
    last_full_check: dict[str, datetime] = Field(default_factory=dict)
    held_back: dict[str, list[str]] = Field(default_factory=dict)

    def legacy_cursor(self, object_type: str) -> datetime | None:
        """Return the checkpoint saved by the first versions of the connector."""
        value = (self.model_extra or {}).get(f"cursor_{object_type}")
        try:
            cursor = datetime.fromisoformat(value) if value else None
        except (TypeError, ValueError):
            return None
        if cursor and cursor.tzinfo is None:
            cursor = cursor.replace(tzinfo=timezone.utc)
        return cursor

    def drop_legacy(self, object_type: str) -> None:
        """Remove the keys of the first versions, once they are not needed."""
        extra = self.model_extra or {}
        for key in (
            f"cursor_{object_type}",
            f"cursor_ids_{object_type}",
            "fingerprints",
            "managed_ids",
            "split_failures",
        ):
            extra.pop(key, None)
