"""BreachSpider connector entry point.

1. Load and validate the configuration (`ConnectorSettings`).
2. Create the enrichment processor: `SoftwareProcessor` links a Software observable to the CVEs that affect
   its exact version.
3. Create the connector and start it. `InternalEnrichmentConnector` (from `connectors-sdk`) checks the scope
   and the TLP, calls the processor and sends the bundle to OpenCTI.
"""

import traceback

from connector import ConnectorSettings
from connector.enrichment_processors import SoftwareProcessor
from connectors_sdk import BaseEnrichmentProcessor, InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()

        enrichment_processors: list[BaseEnrichmentProcessor[ConnectorSettings]] = [
            SoftwareProcessor(),
        ]

        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=enrichment_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
