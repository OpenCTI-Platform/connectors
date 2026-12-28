from copy import deepcopy
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import BaseConfigModel, ConfigValidationError
from settings import ConnectorSettings

CONNECTOR_ID_DEFAULT = "7d76a256-1ac6-4d4f-ab67-73ab151118f3"

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "live_stream_id": "live-stream-id",
    },
    "chronicle": {
        "url": "https://backstory.googleapis.com",
        "list_name": "opencti_indicators",
        "project_id": "test-project",
        "private_key_id": "test-private-key-id",
        "private_key": "test-private-key",
        "client_email": "test@test-project.iam.gserviceaccount.com",
        "client_id": "123456789",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "auth_provider_cert": "https://www.googleapis.com/oauth2/v1/certs",
        "client_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/test",
    },
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"],
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "chronicle",
        "log_level": "error",
        "live_stream_id": "live-stream-id",
        "live_stream_listen_delete": False,
        "live_stream_no_dependencies": False,
        "consumer_count": 3,
    },
    "chronicle": {
        **MINIMAL_VALID_SETTINGS_DICT["chronicle"],
        "ignore_types": "relationship,identity",
    },
    "metrics": {
        "enable": True,
        "port": 9200,
        "addr": "127.0.0.1",
    },
}

REQUIRED_CHRONICLE_FIELDS = list(MINIMAL_VALID_SETTINGS_DICT["chronicle"])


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
    assert isinstance(settings.chronicle, BaseConfigModel)
    assert isinstance(settings.metrics, BaseConfigModel)


def test_settings_should_read_every_field():
    settings = _build_settings(FULL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["chronicle"]
    assert settings.connector.live_stream_id == "live-stream-id"
    assert settings.connector.live_stream_listen_delete is False
    assert settings.connector.live_stream_no_dependencies is False
    assert settings.connector.consumer_count == 3
    assert settings.chronicle.url == "https://backstory.googleapis.com"
    assert settings.chronicle.list_name == "opencti_indicators"
    assert settings.chronicle.project_id == "test-project"
    assert settings.chronicle.private_key_id.get_secret_value() == "test-private-key-id"
    assert settings.chronicle.private_key.get_secret_value() == "test-private-key"
    assert settings.chronicle.ignore_types == ["relationship", "identity"]
    assert settings.metrics.enable is True
    assert settings.metrics.port == 9200
    assert settings.metrics.addr == "127.0.0.1"


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Chronicle"
    assert settings.connector.scope == ["chronicle"]
    assert settings.connector.log_level == "error"
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True
    assert settings.connector.consumer_count == 10
    assert settings.chronicle.ignore_types == ["relationship", "marking-definition"]
    assert settings.metrics.enable is False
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
        *[
            pytest.param(_without("chronicle", field), id=f"missing_chronicle_{field}")
            for field in REQUIRED_CHRONICLE_FIELDS
        ],
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _build_settings(settings_dict)
