from copy import deepcopy
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorSettings,
    ConfigValidationError,
)
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"live_stream_id": "live"},
    "webhook": {"type": "URL", "url": "https://webhook.example.com"},
}


def _settings_dict(section: str, **values: Any) -> dict[str, Any]:
    """Return the minimal valid dict with `values` set in `section`."""
    settings_dict = deepcopy(MINIMAL_VALID_SETTINGS_DICT)
    settings_dict.setdefault(section, {}).update(values)
    return settings_dict


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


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
                    "scope": "test, connector",
                    "log_level": "error",
                    "live_stream_id": "live",
                    "live_stream_listen_delete": True,
                    "live_stream_no_dependencies": True,
                    "consumer_count": 2,
                },
                "webhook": {
                    "type": "URL",
                    "url": "https://webhook.example.com",
                    "auth_type": "TOKEN",
                    "header": "Authorization",
                    "token": "test-token",
                },
                "metrics": {"enable": True, "addr": "127.0.0.1", "port": 9000},
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.webhook, BaseConfigModel) is True
    assert isinstance(settings.metrics, BaseConfigModel) is True
    expected = settings_dict
    assert settings.connector.consumer_count == expected["connector"].get(
        "consumer_count", 10
    )
    assert settings.metrics.port == expected.get("metrics", {}).get("port", 9113)
    token = settings.webhook.token
    assert (token.get_secret_value() if token else None) == expected["webhook"].get(
        "token"
    )


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "OpenCTI Webhook Stream Connector"
    assert settings.connector.scope == ["webhook"]
    assert settings.connector.consumer_count == 10
    assert settings.webhook.auth_type == "NONE"
    assert settings.webhook.header is None
    assert settings.webhook.token is None
    assert settings.metrics.enable is False
    assert settings.metrics.addr == "0.0.0.0"
    assert settings.metrics.port == 9113


def test_settings_should_default_connector_id():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "6581e610-5650-436c-91b9-d1d2c4bc37a8"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {k: v for k, v in MINIMAL_VALID_SETTINGS_DICT.items() if k != "opencti"},
            id="missing_opencti",
        ),
        pytest.param(_settings_dict("opencti", token=None), id="missing_opencti_token"),
        pytest.param(
            _settings_dict("connector", id=123), id="invalid_connector_id_type"
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {}},
            id="missing_live_stream_id",
        ),
        pytest.param(_settings_dict("webhook", type=None), id="missing_webhook_type"),
        pytest.param(_settings_dict("webhook", type="SMTP"), id="invalid_type"),
        pytest.param(_settings_dict("webhook", url=None), id="missing_webhook_url"),
        pytest.param(
            _settings_dict("webhook", auth_type="BASIC"), id="invalid_auth_type"
        ),
        pytest.param(
            _settings_dict("connector", consumer_count=0), id="invalid_consumer_count"
        ),
        pytest.param(_settings_dict("metrics", port=0), id="port_too_low"),
        pytest.param(_settings_dict("metrics", port=65536), id="port_too_high"),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _build_settings(settings_dict)
