import sys
from pathlib import Path
from unittest.mock import MagicMock, Mock, create_autospec

import pytest
from connectors_sdk import ErrorStore
from pycti import OpenCTIConnectorHelper
from pycti.connector.opencti_connector_helper import ConnectorInfo
from pycti.utils.opencti_logger import logger

src_dir = str(Path(__file__).parent.parent.joinpath("src").absolute())
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)


@pytest.fixture(autouse=True)
def empty_error_store():
    """Give each test an empty, recording ``ErrorStore``: the whole process shares it.

    The errors are kept only while the store is recording, as during a run.
    """
    ErrorStore().start_recording()
    yield ErrorStore()
    ErrorStore().stop_recording()


@pytest.fixture
def run_through_pycti():
    """Return a function that runs a callback once, as pycti's schedule_iso does.

    The function returns the errors that pycti reports to OpenCTI for this run, so
    the tests check the real contract between report_connector_errors and pycti.
    """

    def run(callback) -> list[dict]:
        pycti_logger = create_autospec(logger("ERROR")("test-connector"), instance=True)
        pycti_helper = MagicMock(
            connector_info=ConnectorInfo(logger=pycti_logger),
            connector_logger=pycti_logger,
        )
        OpenCTIConnectorHelper._run_and_collect_errors(pycti_helper, callback)
        return pycti_helper.connector_info.errors

    return run


def _secret(value):
    """Tiny stand-in for a Pydantic ``SecretStr`` that the client only ever calls ``.get_secret_value()`` on."""
    secret = Mock()
    secret.get_secret_value.return_value = value
    return secret


@pytest.fixture
def mock_helper():
    helper = Mock()
    helper.connector_logger = Mock()
    return helper


@pytest.fixture
def mock_config_api_key():
    """Config exposing only the deprecated static API key path."""
    config = Mock()
    config.teamt5.api_key = _secret("test-key")
    config.teamt5.client_id = None
    config.teamt5.client_secret = None
    config.teamt5.api_base_url = "https://api.threatvision.org/"
    return config


@pytest.fixture
def mock_config_oauth():
    """Config exposing only the OAuth 2.0 client-credentials path."""
    config = Mock()
    config.teamt5.api_key = None
    config.teamt5.client_id = _secret("cid")
    config.teamt5.client_secret = _secret("csecret")
    config.teamt5.api_base_url = "https://api.threatvision.org/"
    return config


@pytest.fixture
def mock_config_both():
    """Config exposing both paths — OAuth should take precedence."""
    config = Mock()
    config.teamt5.api_key = _secret("legacy-key")
    config.teamt5.client_id = _secret("cid")
    config.teamt5.client_secret = _secret("csecret")
    config.teamt5.api_base_url = "https://api.threatvision.org/"
    return config
