"""Entry point of the whatoblock IP Intelligence enrichment connector.

`WhatoblockConnector`, an `InternalEnrichmentConnector` (connectors-sdk), listens
to the enrichment messages, checks the scope and the TLP, then sends the
original bundle with the objects `IPProcessor` builds.
"""

import traceback

from connector import ConnectorSettings, IPProcessor, WhatoblockConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        connector = WhatoblockConnector(settings=settings, processor=IPProcessor())
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
