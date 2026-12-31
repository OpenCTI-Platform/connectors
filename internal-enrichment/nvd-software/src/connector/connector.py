"""The connector, with the warnings of the processor in the message of OpenCTI."""

from typing import Any

from connector.enrichment_processors import SoftwareProcessor
from connector.settings import ConnectorSettings
from connectors_sdk import InternalEnrichmentConnector


class NvdSoftwareConnector(InternalEnrichmentConnector[ConnectorSettings]):
    """Enrich the software, and tell the user when their data could not be used as is."""

    def __init__(self, settings: ConnectorSettings) -> None:
        """Create the connector with its only processor."""
        self.processor = SoftwareProcessor()
        super().__init__(settings=settings, enrichment_processors=[self.processor])

    def callback(self, data: dict[str, Any]) -> str:
        """Handle a message, and add the warnings to the message shown in OpenCTI."""
        # Here and not in the processor: a message can be refused before it
        self.processor.warnings.clear()
        outcome = super().callback(data)
        return ". Warning: ".join([outcome, *self.processor.warnings])
