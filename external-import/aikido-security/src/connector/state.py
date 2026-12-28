"""Connector persisted state."""

from datetime import datetime

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Checkpoints used to resume imports across connector runs.

    Attributes:
        malware_last_updated: `last_updated` of the newest malware feed record
            imported so far. The next run reads the feed down to this date.
    """

    malware_last_updated: datetime | None = None
