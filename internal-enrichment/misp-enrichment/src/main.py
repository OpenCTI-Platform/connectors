import traceback

from connector import ConnectorSettings
from connector.enrichment_processors import MispProcessor
from connectors_sdk import BaseEnrichmentProcessor, InternalEnrichmentConnector

if __name__ == "__main__":
    """
    Entry point of the script

    `InternalEnrichmentConnector` (connectors-sdk) listens to the enrichment messages,
    checks the scope and the TLP, then sends the original bundle enriched with the
    objects built by `MispProcessor`.
    """
    try:
        settings = ConnectorSettings()

        enrichment_processors: list[BaseEnrichmentProcessor[ConnectorSettings]] = [
            MispProcessor(),
        ]

        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=enrichment_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
