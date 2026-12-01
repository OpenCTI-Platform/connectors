from typing import Any
from unittest.mock import MagicMock

import anyrun_lookup
import pytest
from anyrun_lookup import AnyRunTILookup
from config import Config
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


class StubConnectorSettings(ConnectorSettings):
    """Valid settings with the values of docker-compose.yml, without any file or env."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "ANY.RUN TI Lookup",
                    "scope": "StixFile,Url",
                    "log_level": "error",
                    "auto": False,
                },
                "anyrun": {
                    "api_key": "test-api-key",
                    "lookup_depth": 30,
                },
            }
        )


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "ANY.RUN TI Lookup"
    assert helper.connect_scope == "StixFile,Url"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(anyrun_lookup, "ConnectorSettings", StubConnectorSettings)
    monkeypatch.setattr(OpenCTIConnectorHelper, "send_stix2_bundle", MagicMock())
    lookup_connector = MagicMock()
    lookup_connector.__enter__.return_value = lookup_connector
    lookup_connector_class = MagicMock(return_value=lookup_connector)
    monkeypatch.setattr(anyrun_lookup, "LookupConnector", lookup_connector_class)

    connector = AnyRunTILookup(Config())

    assert isinstance(connector._settings, StubConnectorSettings)
    assert connector._helper.connect_id == "connector-id"

    # The API key is unwrapped and the depth reaches the SDK call.
    connector._prepare_lookup_params = MagicMock(return_value={"domain_name": "a.com"})
    connector._get_intelligence()

    assert lookup_connector_class.call_args.args[0] == "test-api-key"
    lookup_connector.get_intelligence.assert_called_once_with(
        domain_name="a.com", lookup_depth=30
    )
