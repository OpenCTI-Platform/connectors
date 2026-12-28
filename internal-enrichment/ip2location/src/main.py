"""Entry point of the IP2Location.io internal enrichment connector.

`InternalEnrichmentConnector` (connectors-sdk) listens to the enrichment
messages, checks the scope and the TLP of the entity (`CONNECTOR_MAX_TLP`)
before any API call, then sends the bundle enriched with the objects built by
`IP2LocationProcessor`.
"""

import traceback

from connector import ConnectorSettings, IP2LocationProcessor
from connectors_sdk import InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()

        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=[IP2LocationProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
