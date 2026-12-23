"""HC IntelLab connector entry point.

Loads the settings and state, then starts the external-import loop from
`connectors-sdk`: every `CONNECTOR_DURATION_PERIOD`, `EntitiesProcessor` reads the
team's entities from the HC IntelLab Data API and sends them to OpenCTI.
"""

import traceback

from connector import ConnectorSettings, ConnectorState
from connector.data_processors import EntitiesProcessor
from connectors_sdk import ExternalImportConnector

if __name__ == "__main__":
    try:
        connector = ExternalImportConnector(
            settings=ConnectorSettings(),
            state=ConnectorState(),
            data_processors=[EntitiesProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
