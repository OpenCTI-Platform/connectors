from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import BaseStreamConnectorSettings, ConfigValidationError
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"live_stream_id": "live-stream-id"},
    "xsoar": {
        "url": "https://xsoar.example.com",
        "key_id": "test-key-id",
        "key": "test-key",
    },
}


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _without(path: str) -> dict[str, Any]:
    """Return a copy of the minimal dict without the `section.field` given."""
    section, field = path.split(".")
    data = {k: dict(v) for k, v in MINIMAL_VALID_SETTINGS_DICT.items()}
    del data[section][field]
    return data


def test_settings_should_be_stream_connector_settings():
    assert issubclass(ConnectorSettings, BaseStreamConnectorSettings) is True


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "xsoar, other",
                    "log_level": "error",
                    "live_stream_id": "live-stream-id",
                    "live_stream_listen_delete": False,
                    "live_stream_no_dependencies": False,
                    "consumer_count": 3,
                },
                "xsoar": {
                    "url": "https://xsoar.example.com",
                    "key_id": "test-key-id",
                    "key": "test-key",
                    "ssl_verify": False,
                },
                "metrics": {"enable": True, "port": 9200, "addr": "127.0.0.1"},
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build_settings(settings_dict)

    assert settings.xsoar.url == settings_dict["xsoar"]["url"]
    assert settings.xsoar.key.get_secret_value() == settings_dict["xsoar"]["key"]


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "PAN Cortex XSOAR Intel"
    assert settings.connector.scope == ["xsoar"]
    assert settings.connector.log_level == "error"
    assert settings.connector.consumer_count == 10
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True
    assert settings.xsoar.ssl_verify is True
    assert settings.metrics.enable is False
    assert settings.metrics.port == 9113
    assert settings.metrics.addr == "0.0.0.0"


def test_settings_should_default_connector_id():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "0f49d351-40b1-4a91-8ad1-563c206f9d25"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(_without("opencti.token"), id="missing_opencti_token"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"live_stream_id": "live", "id": 123},
            },
            id="invalid_connector_id",
        ),
        pytest.param(_without("connector.live_stream_id"), id="missing_live_stream_id"),
        pytest.param(_without("xsoar.url"), id="missing_xsoar_url"),
        pytest.param(_without("xsoar.key_id"), id="missing_xsoar_key_id"),
        pytest.param(_without("xsoar.key"), id="missing_xsoar_key"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"live_stream_id": "live", "consumer_count": 0},
            },
            id="consumer_count_below_minimum",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "metrics": {"port": 65536}},
            id="metrics_port_out_of_range",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _build_settings(settings_dict)


def test_settings_should_not_leak_secrets_in_validation_errors():
    settings_dict = _without("xsoar.url")
    settings_dict["xsoar"] = {
        "key_id": "super-secret-key-id",
        "key": "super-secret-key-value",
    }

    with pytest.raises(ConfigValidationError) as exc_info:
        _build_settings(settings_dict)

    for text in (str(exc_info.value), str(exc_info.value.__cause__)):
        assert "super-secret-key-id" not in text
        assert "super-secret-key-value" not in text
