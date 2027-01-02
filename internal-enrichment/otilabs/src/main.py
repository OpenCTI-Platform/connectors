"""Entry point of the OTI Labs enrichment connector."""

import traceback

from connector import ConnectorSettings, DomainProcessor
from connectors_sdk import InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=[DomainProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
