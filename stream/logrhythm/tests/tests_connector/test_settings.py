from copy import deepcopy
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import BaseConfigModel, ConfigValidationError
from settings import ConnectorSettings

CONNECTOR_ID_DEFAULT = "bddfd745-040a-4cc3-9ed9-f5bc751f272b"

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "live_stream_id": "live-stream-id",
    },
    "logrhythm": {
        "url": "https://logrhythm.example.com:8501/lr-admin-api",
        "token": "test-logrhythm-token",
        "entity": "Primary Site",
    },
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "logrhythm",
        "log_level": "error",
        "live_stream_id": "live-stream-id",
        "live_stream_listen_delete": False,
        "live_stream_no_dependencies": False,
        "consumer_count": 3,
    },
    "logrhythm": {
        "url": "https://logrhythm.example.com:8501/lr-admin-api",
        "token": "test-logrhythm-token",
        "ssl_verify": True,
        "entity": "Primary Site",
        "list_name": "opencti",
        "ignore_types": "label,marking-definition",
    },
    "metrics": {
        "enable": False,
        "port": 9200,
        "addr": "127.0.0.1",
    },
}


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(deepcopy(settings_dict))

    return FakeConnectorSettings()


def _without(section: str, key: str) -> dict[str, Any]:
    settings_dict = {
        name: dict(values) for name, values in MINIMAL_VALID_SETTINGS_DICT.items()
    }
    del settings_dict[section][key]
    return settings_dict


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel)
    assert isinstance(settings.connector, BaseConfigModel)
    assert isinstance(settings.logrhythm, BaseConfigModel)
    assert isinstance(settings.metrics, BaseConfigModel)


def test_settings_should_read_every_field():
    settings = _build_settings(FULL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["logrhythm"]
    assert settings.connector.live_stream_id == "live-stream-id"
    assert settings.connector.live_stream_listen_delete is False
    assert settings.connector.live_stream_no_dependencies is False
    assert settings.connector.consumer_count == 3
    assert settings.logrhythm.url == "https://logrhythm.example.com:8501/lr-admin-api"
    assert settings.logrhythm.token.get_secret_value() == "test-logrhythm-token"
    assert settings.logrhythm.ssl_verify is True
    assert settings.logrhythm.entity == "Primary Site"
    assert settings.logrhythm.list_name == "opencti"
    assert settings.logrhythm.ignore_types == ["label", "marking-definition"]
    assert settings.metrics.enable is False
    assert settings.metrics.port == 9200
    assert settings.metrics.addr == "127.0.0.1"


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Logrhythm"
    assert settings.connector.scope == ["logrhythm"]
    assert settings.connector.log_level == "error"
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True
    assert settings.connector.consumer_count == 5
    assert settings.logrhythm.ssl_verify is False
    assert settings.logrhythm.list_name == "prefix"
    assert settings.logrhythm.ignore_types == [
        "label",
        "marking-definition",
        "identity",
        "organization",
    ]
    assert settings.metrics.enable is True
    assert settings.metrics.port == 9113
    assert settings.metrics.addr == "0.0.0.0"


def test_settings_should_default_connector_id():
    settings = _build_settings(_without("connector", "id"))

    assert settings.connector.id == CONNECTOR_ID_DEFAULT
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(_without("opencti", "token"), id="missing_opencti_token"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {
                    **MINIMAL_VALID_SETTINGS_DICT["connector"],
                    "id": 123,
                },
            },
            id="invalid_connector_id_type",
        ),
        pytest.param(
            _without("connector", "live_stream_id"), id="missing_live_stream_id"
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {
                    **MINIMAL_VALID_SETTINGS_DICT["connector"],
                    "consumer_count": 0,
                },
            },
            id="invalid_consumer_count",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "metrics": {"port": 70000}},
            id="invalid_metrics_port",
        ),
        pytest.param(_without("logrhythm", "url"), id="missing_logrhythm_url"),
        pytest.param(_without("logrhythm", "token"), id="missing_logrhythm_token"),
        pytest.param(_without("logrhythm", "entity"), id="missing_logrhythm_entity"),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _build_settings(settings_dict)


def test_settings_should_accept_legacy_lower_case_entity_env_var(monkeypatch, tmp_path):
    """The legacy code read `LOGRHYTHM_entity`: it must still set `logrhythm.entity`."""
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "test-token")
    monkeypatch.setenv("CONNECTOR_LIVE_STREAM_ID", "live-stream-id")
    monkeypatch.setenv("LOGRHYTHM_URL", "https://logrhythm.example.com:8501")
    monkeypatch.setenv("LOGRHYTHM_TOKEN", "test-logrhythm-token")
    monkeypatch.setenv("LOGRHYTHM_entity", "Primary Site")

    settings = ConnectorSettings()

    assert settings.logrhythm.entity == "Primary Site"
