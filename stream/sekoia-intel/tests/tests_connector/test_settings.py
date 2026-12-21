from copy import deepcopy
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import BaseConfigModel, ConfigValidationError
from sekoia_intel_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "live_stream_id": "live-stream-id",
    },
    "sekoia_intel": {
        "url": "https://api.sekoia.io/v2/inthreat/ioc-collections",
        "apikey": "test-api-key",
        "ioc_collection_uuid": "test-collection-uuid",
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
        "scope": "indicator,report",
        "log_level": "info",
        "live_stream_id": "live-stream-id",
        "live_stream_listen_delete": False,
        "live_stream_no_dependencies": False,
    },
    "sekoia_intel": {
        "url": "https://api.sekoia.io/v2/inthreat/ioc-collections",
        "apikey": "test-api-key",
        "ioc_collection_uuid": "test-collection-uuid",
    },
}


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict, without reading env vars or files."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(deepcopy(settings_dict))

    return FakeConnectorSettings()


def _without(settings_dict: dict[str, Any], section: str, key: str) -> dict:
    """Return a copy of `settings_dict` without `section.key`."""
    copy = deepcopy(settings_dict)
    del copy[section][key]
    return copy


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
    assert isinstance(settings.sekoia_intel, BaseConfigModel)
    assert settings.connector.type == "STREAM"
    assert settings.connector.live_stream_id == "live-stream-id"
    assert (
        settings.sekoia_intel.url == "https://api.sekoia.io/v2/inthreat/ioc-collections"
    )
    assert settings.sekoia_intel.apikey.get_secret_value() == "test-api-key"
    assert settings.sekoia_intel.ioc_collection_uuid == "test-collection-uuid"


def test_settings_should_keep_non_default_values():
    settings = _build_settings(FULL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["indicator", "report"]
    assert settings.connector.log_level == "info"
    assert settings.connector.live_stream_listen_delete is False
    assert settings.connector.live_stream_no_dependencies is False


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Sekoia.io Intel Stream"
    assert settings.connector.scope == ["indicator"]
    assert settings.connector.log_level == "error"
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True


def test_settings_should_default_connector_id():
    settings = _build_settings(_without(MINIMAL_VALID_SETTINGS_DICT, "connector", "id"))

    assert settings.connector.id == "cf386bda-4620-4cb5-982e-f32eb25cc3a1"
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
                "connector": {
                    **MINIMAL_VALID_SETTINGS_DICT["connector"],
                    "id": 123456,
                },
            },
            id="connector_id_as_int",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "connector", "live_stream_id"),
            id="missing_connector_live_stream_id",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "sekoia_intel", "url"),
            id="missing_sekoia_intel_url",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "sekoia_intel", "apikey"),
            id="missing_sekoia_intel_apikey",
        ),
        pytest.param(
            _without(
                MINIMAL_VALID_SETTINGS_DICT, "sekoia_intel", "ioc_collection_uuid"
            ),
            id="missing_sekoia_intel_ioc_collection_uuid",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _build_settings(settings_dict)
