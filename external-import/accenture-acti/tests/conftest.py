import os
import sys
from unittest.mock import MagicMock, create_autospec

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))
import pytest
from connectors_sdk import ErrorStore
from pycti import OpenCTIConnectorHelper
from pycti.connector.opencti_connector_helper import ConnectorInfo
from pycti.utils.opencti_logger import logger


@pytest.fixture(autouse=True)
def error_store_not_recording():
    """ErrorStore is a singleton: no test starts or ends with it recording."""
    ErrorStore().stop_recording()
    yield
    ErrorStore().stop_recording()


@pytest.fixture
def run_once():
    """Return a function that runs a connector once, as pycti's schedule_iso does.

    The function returns the errors that pycti reports to OpenCTI for this run, so
    the tests check the real contract between report_connector_errors and pycti.
    """

    def run(connector) -> list[dict]:
        pycti_logger = create_autospec(logger("ERROR")("test-connector"), instance=True)
        pycti_helper = MagicMock(
            connector_info=ConnectorInfo(logger=pycti_logger),
            connector_logger=pycti_logger,
        )
        OpenCTIConnectorHelper._run_and_collect_errors(
            pycti_helper, connector.process_message
        )
        return pycti_helper.connector_info.errors

    return run
