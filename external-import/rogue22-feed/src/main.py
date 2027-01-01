"""Connector entry point: load the settings and the state, create the processor and start."""

import traceback

from connector import ConnectorSettings, ConnectorState
from connector.data_processors import IndicatorsProcessor
from connectors_sdk import BaseDataProcessor
from connectors_sdk import ExternalImportConnector as Rogue22FeedConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        state = ConnectorState()

        data_processors: list[BaseDataProcessor[ConnectorSettings, ConnectorState]] = [
            IndicatorsProcessor(),
        ]

        connector = Rogue22FeedConnector(
            settings=settings,
            state=state,
            data_processors=data_processors,
        )
        connector.start()
    except Exception:
        # Full traceback and a non-zero exit code, so Docker sees the failure.
        traceback.print_exc()
        exit(1)
