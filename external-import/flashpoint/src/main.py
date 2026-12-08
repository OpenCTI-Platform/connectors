import sys
import traceback

from flashpoint_connector import ConnectorSettings, FlashpointConnector
from pycti import OpenCTIConnectorHelper

if __name__ == "__main__":
    """
    Entry point of the script

    - traceback.print_exc(): This function prints the traceback of the exception to the standard error (stderr).
    The traceback includes information about the point in the program where the exception occurred,
    which is very useful for debugging purposes.
    - sys.exit(1): effective way to terminate a Python program when an error is encountered.
    It signals to the operating system and any calling processes that the program did not complete successfully.
    """
    try:
        config = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config.to_helper_config())

        connector = FlashpointConnector(config=config, helper=helper)
        connector.run()
    except Exception:
        traceback.print_exc()
        sys.exit(1)
