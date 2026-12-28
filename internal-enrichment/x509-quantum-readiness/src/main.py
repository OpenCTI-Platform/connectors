"""Connector entry point.

Loads the settings, creates the processor and starts the connector. See
`templates/internal-enrichment/src/main.py` for the steps.
"""

import traceback

from connector import ConnectorSettings, X509QuantumProcessor
from connectors_sdk import InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=[X509QuantumProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
