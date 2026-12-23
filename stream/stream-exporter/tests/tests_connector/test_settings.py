import copy
from typing import Any
from uuid import UUID

import pytest
from connector.settings import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorSettings,
    ConfigValidationError,
)

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"live_stream_id": "live"},
    "minio": {
        "endpoint": "minio",
        "port": 9000,
        "bucket": "opencti-export",
        "folder": "opencti-stream",
        "access_key": "test-access-key",
        "secret_key": "test-secret-key",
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
        "live_stream_listen_delete": True,
        "live_stream_no_dependencies": True,
    },
    "queue": {"size": 10},
    "minio": {
        "endpoint": "minio",
        "port": 9000,
        "bucket": "opencti-export",
        "folder": "opencti-stream",
        "access_key": "test-access-key",
        "secret_key": "test-secret-key",
        "secure": True,
        "cert_check": False,
    },
    "write": {"every_sec": 10},
}


def _fake_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict, without reading env vars or files."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(copy.deepcopy(settings_dict))

    return FakeConnectorSettings()


def test_settings_should_be_stream_connector_settings():
    assert issubclass(ConnectorSettings, BaseStreamConnectorSettings) is True


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _fake_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.queue, BaseConfigModel) is True
    assert isinstance(settings.minio, BaseConfigModel) is True
    assert isinstance(settings.write, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    settings = _fake_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "StreamExporterConnector"
    assert settings.connector.scope == ["stream-exporter"]
    assert settings.connector.live_stream_no_dependencies is False
    assert settings.queue.size == 1_000
    assert settings.minio.secure is False
    assert settings.minio.cert_check is True
    assert settings.write.every_sec == 900


def test_settings_should_default_connector_id():
    settings = _fake_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "269d097f-85d5-46cf-85df-0a076e6febfe"
    assert UUID(settings.connector.id).version == 4


def test_settings_should_hide_secrets():
    settings = _fake_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert "test-secret-key" not in repr(settings.minio)
    assert settings.minio.secret_key.get_secret_value() == "test-secret-key"
    assert settings.minio.access_key.get_secret_value() == "test-access-key"


def _without(section: str, field: str) -> dict[str, Any]:
    return {
        **MINIMAL_VALID_SETTINGS_DICT,
        section: {
            k: v for k, v in MINIMAL_VALID_SETTINGS_DICT[section].items() if k != field
        },
    }


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(_without("opencti", "token"), id="missing_opencti_token"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"live_stream_id": "live", "id": 1},
            },
            id="invalid_connector_id",
        ),
        pytest.param(_without("connector", "live_stream_id"), id="missing_stream_id"),
        pytest.param(_without("minio", "endpoint"), id="missing_minio_endpoint"),
        pytest.param(_without("minio", "port"), id="missing_minio_port"),
        pytest.param(_without("minio", "bucket"), id="missing_minio_bucket"),
        pytest.param(_without("minio", "folder"), id="missing_minio_folder"),
        pytest.param(_without("minio", "access_key"), id="missing_minio_access_key"),
        pytest.param(_without("minio", "secret_key"), id="missing_minio_secret_key"),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _fake_settings(settings_dict)
    assert "Error validating configuration" in str(err)
