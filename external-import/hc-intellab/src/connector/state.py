"""Connector state, persisted by OpenCTI between runs."""

from datetime import datetime

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Where the next sync starts from.

    Attributes:
        last_synced_at: The `syncedAt` of the last complete sync. The next sync
            asks only for entities changed since then.
        last_full_sync_at: When every entity was last read, to know when the
            next full sync is due.
    """

    last_synced_at: datetime | None = None
    last_full_sync_at: datetime | None = None
