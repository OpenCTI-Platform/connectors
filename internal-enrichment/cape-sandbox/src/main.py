import traceback

from connector import CapeSandboxConnector, ConnectorSettings
from pycti import OpenCTIConnectorHelper

if __name__ == "__main__":
    try:
        config = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config=config.to_helper_config())
        connector = CapeSandboxConnector(config=config, helper=helper)
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
