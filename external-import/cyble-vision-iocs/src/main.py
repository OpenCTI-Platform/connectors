"""Cyble Vision IOCs external-import connector entry point."""

import traceback

from connector import (
    ConnectorSettings,
    ConnectorState,
    CybleVisionIocsConnector,
    IocsProcessor,
)

if __name__ == "__main__":
    try:
        connector = CybleVisionIocsConnector(
            settings=ConnectorSettings(),
            state=ConnectorState(),
            data_processors=[IocsProcessor()],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
