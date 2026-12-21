"""Connector entry point: load the settings, create the processors and start."""

import traceback

from connector import ConnectorSettings
from connector.enrichment_processors import IPv4Processor, IPv6Processor
from connectors_sdk import BaseEnrichmentProcessor
from connectors_sdk import InternalEnrichmentConnector as Rogue22Connector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()

        enrichment_processors: list[BaseEnrichmentProcessor[ConnectorSettings]] = [
            IPv4Processor(),
            IPv6Processor(),
        ]

        connector = Rogue22Connector(
            settings=settings,
            enrichment_processors=enrichment_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
