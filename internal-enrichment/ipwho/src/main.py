"""Entry point of the IPWho.org internal enrichment connector.

`InternalEnrichmentConnector` (connectors-sdk) listens to the enrichment
messages, checks the scope and the TLP of the entity (`CONNECTOR_MAX_TLP`)
before any API call, then sends the bundle enriched with the objects built by
`IPProcessor`.
"""

import traceback

from connector import ConnectorSettings
from connector.enrichment_processors import IPProcessor
from connectors_sdk import BaseEnrichmentProcessor, InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()

        enrichment_processors: list[BaseEnrichmentProcessor[ConnectorSettings]] = [
            IPProcessor(),
        ]

        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=enrichment_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
