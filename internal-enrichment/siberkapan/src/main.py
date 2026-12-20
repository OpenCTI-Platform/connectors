"""SiberKapan connector entry point.

Loads the settings, creates the enrichment processors (IPv4 addresses, and
domain names, hostnames and URLs) and starts the connector.
"""

import traceback

from connector import ConnectorSettings
from connector.enrichment_processors import DomainProcessor, IPv4Processor
from connectors_sdk import BaseEnrichmentProcessor
from connectors_sdk import InternalEnrichmentConnector as SiberkapanConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()

        enrichment_processors: list[BaseEnrichmentProcessor[ConnectorSettings]] = [
            IPv4Processor(),
            DomainProcessor(),
        ]

        connector = SiberkapanConnector(
            settings=settings,
            enrichment_processors=enrichment_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
