"""The connector: connectors-sdk's `InternalEnrichmentConnector`, with the draft of each message."""

from typing import Any

from connector.enrichment_processors import IPProcessor
from connector.settings import ConnectorSettings
from connectors_sdk import InternalEnrichmentConnector


class WhatoblockConnector(InternalEnrichmentConnector[ConnectorSettings]):
    """Enriches IP addresses, in the draft of the message when there is one.

    Before each message, pycti sets the draft of the message (`internal.draft_id`)
    on the helper and its API clients, so the bundle goes to that draft, and
    resets it after. The processor reads and updates earlier results with its own
    OpenCTI API client: it gets the same draft for the message, and live
    knowledge again after it. An enrichment in a draft then changes only the draft.
    """

    def __init__(self, settings: ConnectorSettings, processor: IPProcessor) -> None:
        """Create the connector.

        Args:
            settings: The connector settings.
            processor: The processor of IPv4 and IPv6 addresses.
        """
        super().__init__(settings=settings, enrichment_processors=[processor])
        self.processor = processor

    def callback(self, data: dict[str, Any]) -> str:
        """Handle one message in its draft, then go back to live knowledge."""
        self.processor.set_draft_id(self._helper.draft_id or "")
        try:
            return super().callback(data)
        finally:
            self.processor.set_draft_id("")
