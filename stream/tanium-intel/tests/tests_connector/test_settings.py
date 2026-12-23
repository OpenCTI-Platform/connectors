from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from pydantic import SecretStr
from tanium_intel_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"live_stream_id": "live"},
    "tanium_intel": {
        "url": "https://tanium.example.com/api/v2",
        "url_console": "https://tanium.example.com",
        "token": "tanium-token",
    },
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "test, connector",
        "log_level": "error",
        "live_stream_id": "live",
        "live_stream_listen_delete": False,
        "live_stream_no_dependencies": False,
    },
    "tanium_intel": {
        "url": "https://tanium.example.com/api/v2",
        "url_console": "https://tanium.example.com",
        "ssl_verify": False,
        "token": "tanium-token",
        "hashes_in_reputation": False,
        "no_hashes_in_intels": False,
        "auto_ondemand_scan": False,
        "computer_groups": "1, 2",
        "deploy_intel": False,
    },
}


def _settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _without(settings_dict: dict, section: str, field: str) -> dict:
    return {
        **settings_dict,
        section: {k: v for k, v in settings_dict[section].items() if k != field},
    }


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _settings(settings_dict)

    assert settings.tanium_intel.url == settings_dict["tanium_intel"]["url"]
    assert isinstance(settings.tanium_intel.token, SecretStr)


def test_settings_should_parse_full_input():
    settings = _settings(FULL_VALID_SETTINGS_DICT)

    assert settings.connector.scope == ["test", "connector"]
    assert settings.tanium_intel.computer_groups == ["1", "2"]
    assert settings.tanium_intel.ssl_verify is False
    assert settings.tanium_intel.token.get_secret_value() == "tanium-token"


def test_settings_should_apply_defaults():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Tanium Threat Response Intel"
    assert settings.connector.scope == ["tanium"]
    assert settings.connector.log_level == "error"
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True
    assert settings.tanium_intel.ssl_verify is True
    assert settings.tanium_intel.hashes_in_reputation is True
    assert settings.tanium_intel.no_hashes_in_intels is True
    assert settings.tanium_intel.auto_ondemand_scan is True
    assert settings.tanium_intel.computer_groups == ["1"]
    assert settings.tanium_intel.deploy_intel is True


def test_settings_should_default_connector_id():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "fc42265c-44d7-463e-b002-5a721ec3e95b"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "opencti", "token"),
            id="missing_opencti_token",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"live_stream_id": "live", "id": 1},
            },
            id="invalid_connector_id",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "connector", "live_stream_id"),
            id="missing_live_stream_id",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "tanium_intel", "url"),
            id="missing_tanium_url",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "tanium_intel", "url_console"),
            id="missing_tanium_url_console",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "tanium_intel", "token"),
            id="missing_tanium_token",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _settings(settings_dict)
    assert "Error validating configuration" in str(err)
