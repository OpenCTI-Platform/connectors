"""Connector persisted state for the 0DIN Threat Feed connector."""

from datetime import datetime

from connectors_sdk import ExternalImportConnectorState


class ConnectorState(ExternalImportConnectorState):
    """Checkpoints used to resume the gated threat feed import across runs.

    ``threat_feed_last_updated`` is the update timestamp of the last
    successfully converted threat feed report. The next run passes it as the
    API's ``since`` parameter so already-processed reports are not fetched
    again. It defaults to ``None`` so a fresh connector starts cleanly.
    """

    threat_feed_last_updated: datetime | None = None
