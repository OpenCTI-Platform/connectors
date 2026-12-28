from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from harfanglab_intel_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"live_stream_id": "live"},
    "harfanglab_intel": {
        "url": "https://harfanglab.example.com",
        "token": "harfanglab-token",
        "source_list_name": "from_OpenCTI",
        "rule_maturity": "stable",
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
    "harfanglab_intel": {
        "url": "https://harfanglab.example.com",
        "ssl_verify": False,
        "token": "harfanglab-token",
        "source_list_name": "from_OpenCTI",
        "remove_indicator": True,
        "rule_maturity": "testing",
    },
}


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _without(path: tuple[str, str]) -> dict[str, Any]:
    section, key = path
    return {
        **MINIMAL_VALID_SETTINGS_DICT,
        section: {
            k: v for k, v in MINIMAL_VALID_SETTINGS_DICT[section].items() if k != key
        },
    }


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build_settings(settings_dict)

    assert settings.harfanglab_intel.url == "https://harfanglab.example.com"
    assert settings.harfanglab_intel.token.get_secret_value() == "harfanglab-token"


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "HarfangLab Intel"
    assert settings.connector.scope == ["harfanglab"]
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True
    assert settings.harfanglab_intel.ssl_verify is True
    assert settings.harfanglab_intel.remove_indicator is False


def test_settings_should_default_connector_id():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "b34811b3-8c57-4bfd-84fd-f87740340fb7"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(_without(("opencti", "token")), id="missing_opencti_token"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"live_stream_id": "live", "id": 1},
            },
            id="connector_id_is_not_a_string",
        ),
        pytest.param(
            _without(("connector", "live_stream_id")), id="missing_live_stream_id"
        ),
        pytest.param(_without(("harfanglab_intel", "url")), id="missing_url"),
        pytest.param(_without(("harfanglab_intel", "token")), id="missing_token"),
        pytest.param(
            _without(("harfanglab_intel", "source_list_name")),
            id="missing_source_list_name",
        ),
        pytest.param(
            _without(("harfanglab_intel", "rule_maturity")),
            id="missing_rule_maturity",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "harfanglab_intel": {
                    **MINIMAL_VALID_SETTINGS_DICT["harfanglab_intel"],
                    "rule_maturity": "unknown",
                },
            },
            id="invalid_rule_maturity",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _build_settings(settings_dict)
    assert "Error validating configuration" in str(err.value)
