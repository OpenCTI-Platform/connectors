from typing import Any
from unittest.mock import MagicMock

import pytest
from connector import CapeSandboxConnector, ConnectorSettings
from pycti import OpenCTIConnectorHelper


@pytest.fixture
def settings_dict() -> dict[str, Any]:
    return {
        "opencti": {"url": "http://localhost:8080/", "token": "test-token"},
        "connector": {"id": "connector-id"},
        "cape_sandbox": {
            "url": "https://cape.example.com/apiv2/",
            "token": "cape-token",
        },
    }


def _settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_connector_settings_is_instantiated(settings_dict):
    """The settings are converted to a valid helper config."""
    settings = _settings(settings_dict)
    helper_config = settings.to_helper_config()

    assert helper_config["connector"]["type"] == "INTERNAL_ENRICHMENT"
    assert helper_config["cape_sandbox"]["url"] == "https://cape.example.com/apiv2/"


def test_connector_is_instantiated(settings_dict):
    """The connector reads its configuration from the settings."""
    settings = _settings(settings_dict)
    helper = MagicMock(spec=OpenCTIConnectorHelper)
    helper.api = MagicMock()
    helper.api.identity.create.return_value = {"standard_id": "identity--x"}

    connector = CapeSandboxConnector(config=settings, helper=helper)

    assert connector.helper is helper
    assert connector.identity == "identity--x"
    assert connector.octi_api_url == "http://localhost:8080"
    assert connector.cape_api_url == "https://cape.example.com/apiv2"
    assert connector.headers == {"Authorization": "Token cape-token"}
    assert connector.max_tlp == settings.connector.max_tlp
    assert connector.route == "tor"
    assert connector._max_retries == 10
    assert connector._cooldown_time == 20


def test_connector_has_no_auth_header_without_token(settings_dict):
    """No `Authorization` header is sent when CAPEv2 token auth is not used."""
    del settings_dict["cape_sandbox"]["token"]
    settings = _settings(settings_dict)
    helper = MagicMock(spec=OpenCTIConnectorHelper)
    helper.api = MagicMock()
    helper.api.identity.create.return_value = {"standard_id": "identity--x"}

    connector = CapeSandboxConnector(config=settings, helper=helper)

    assert connector.token is None
    assert connector.headers == {}
