"""Entry point of the Automatio internal enrichment connector.

`InternalEnrichmentConnector` (connectors-sdk) listens to the enrichment
messages, checks the scope and the TLP of the entity (`CONNECTOR_MAX_TLP`)
before any API call, then sends the bundle with the objects built by
`PageProcessor`.
"""

import traceback

from connector import ConnectorSettings
from connector.enrichment_processors import PageProcessor
from connectors_sdk import InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        connector = InternalEnrichmentConnector(
            settings=ConnectorSettings(),
            enrichment_processors=[PageProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
