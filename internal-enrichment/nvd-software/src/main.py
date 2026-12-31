"""Connector entry point."""

import traceback

from connector import ConnectorSettings
from connector.connector import NvdSoftwareConnector

if __name__ == "__main__":
    try:
        connector = NvdSoftwareConnector(settings=ConnectorSettings())
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
