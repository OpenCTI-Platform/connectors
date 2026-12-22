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

    Outside a draft, when the bundle goes to validation (pycti's
    `connect_validate_before_import` from `CONNECTOR_VALIDATE_BEFORE_IMPORT`, or
    the message's `force_validation`), the processor updates nothing through the
    API: the bundle alone goes to validation.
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
        draft_id = self._helper.draft_id or ""
        validation = bool(
            getattr(self._helper, "connect_validate_before_import", False)
            or getattr(self._helper, "force_validation", False)
        )
        self.processor.set_draft_id(draft_id)
        self.processor.allow_direct_updates(bool(draft_id) or not validation)
        try:
            return super().callback(data)
        finally:
            self.processor.set_draft_id("")
            self.processor.allow_direct_updates(True)
