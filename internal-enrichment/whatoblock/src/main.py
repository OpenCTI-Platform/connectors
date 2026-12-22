"""Entry point of the whatoblock IP Intelligence enrichment connector.

`InternalEnrichmentConnector` (connectors-sdk) listens to the enrichment
messages, checks the scope and the TLP, then sends the original bundle with the
objects `IPProcessor` builds.
"""

import traceback

from connector import ConnectorSettings, IPProcessor
from connectors_sdk import InternalEnrichmentConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        connector = InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=[IPProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
