"""Entry point of the TajApps Android C2 Feed connector."""

import traceback

from connector import ConnectorSettings, ConnectorState
from connector.data_processors import IndicatorsProcessor
from connectors_sdk import ExternalImportConnector

if __name__ == "__main__":
    try:
        connector = ExternalImportConnector(
            settings=ConnectorSettings(),
            state=ConnectorState(),
            data_processors=[IndicatorsProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
