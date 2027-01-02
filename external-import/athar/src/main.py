"""Entry point of the Athar connector."""

import traceback

from connector import AtharConnector, ConnectorSettings, ConnectorState
from connector.data_processors import RulesProcessor

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        connector = AtharConnector(
            settings=settings,
            state=ConnectorState(),
            data_processors=[RulesProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
