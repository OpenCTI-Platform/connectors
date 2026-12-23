import copy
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
    "qradar": {"url": "https://qradar.test", "token": "test-qradar-token"},
}


def _without(path: tuple[str, ...]) -> dict[str, Any]:
    """Return a copy of the minimal settings dict without the key at `path`."""
    settings_dict = copy.deepcopy(MINIMAL_VALID_SETTINGS_DICT)
    node = settings_dict
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return settings_dict


def _fake_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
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
                    "name": "Test QRadar",
                    "scope": "qradar, test",
                    "log_level": "error",
                    "live_stream_id": "live",
                    "live_stream_listen_delete": False,
                    "live_stream_no_dependencies": False,
                },
                "qradar": {
                    "url": "https://qradar.test/",
                    "token": "test-qradar-token",
                    "ssl_verify": False,
                    "reference_name": "Test",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _fake_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.qradar, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    settings = _fake_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "QRadar"
    assert settings.connector.scope == ["qradar"]
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True
    assert settings.qradar.ssl_verify is True
    assert settings.qradar.reference_name == "OpenCTI"
    assert settings.qradar.token.get_secret_value() == "test-qradar-token"


def test_settings_should_default_connector_id():
    settings = _fake_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "6f4dc879-6d6b-440d-86dc-341086556b12"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(_without(("opencti", "token")), id="missing_opencti_token"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"live_stream_id": "live", "id": 123},
            },
            id="invalid_connector_id",
        ),
        pytest.param(
            _without(("connector", "live_stream_id")), id="missing_live_stream_id"
        ),
        pytest.param(_without(("qradar", "url")), id="missing_qradar_url"),
        pytest.param(_without(("qradar", "token")), id="missing_qradar_token"),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _fake_settings(settings_dict)
    assert "Error validating configuration" in str(err)
