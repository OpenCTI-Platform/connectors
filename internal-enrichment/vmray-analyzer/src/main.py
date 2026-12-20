import traceback

from connector import ConnectorSettings
from connector.connector import VmrayAnalyzerConnector
from pycti import OpenCTIConnectorHelper

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
        connector = VmrayAnalyzerConnector(config=settings, helper=helper)
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
