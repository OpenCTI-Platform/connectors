"""RST Threat Library connector entry point."""

import traceback

from connector import ConnectorSettings, ConnectorState
from connector.data_processors import ThreatObjectProcessor
from connectors_sdk import BaseDataProcessor, ExternalImportConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        state = ConnectorState()

        # One processor per object type: each type has its own work and checkpoint.
        data_processors: list[BaseDataProcessor[ConnectorSettings, ConnectorState]] = [
            ThreatObjectProcessor(object_type)
            for object_type in settings.rst_threat_library.object_types
        ]

        connector = ExternalImportConnector(
            settings=settings,
            state=state,
            data_processors=data_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
