from typing import Any
from unittest.mock import MagicMock

import pytest
from bambenek_connector import ConnectorBambenek
from bambenek_connector.settings import ConnectorSettings
from pycti import OpenCTIConnectorHelper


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


class StubConnectorSettings(ConnectorSettings):
    """Valid settings, mirroring `docker-compose.yml`, without env or file."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Bambenek",
                    "scope": "ipv4-addr,ipv6-addr,domain,indicator",
                    "log_level": "error",
                    "duration_period": "PT1H",
                },
                "bambenek": {
                    "username": "user",
                    "password": "pass",
                    "collections": "c2_dga,c2_ip,unsupported_collection",
                },
            }
        )


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "Bambenek"
    assert helper.connect_scope == "ipv4-addr,ipv6-addr,domain,indicator"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr(
        "bambenek_connector.connector.ConnectorSettings", StubConnectorSettings
    )

    connector = ConnectorBambenek()

    assert isinstance(connector.config, StubConnectorSettings)
    assert connector.helper.connect_id == "connector-id"
    # unsupported collections are filtered out
    assert connector.collections == ["c2_dga", "c2_ip"]
    # the secret is unwrapped before reaching the HTTP client
    assert connector.client.auth == ("user", "pass")
