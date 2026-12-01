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

DEFAULT_CONNECTOR_ID = "8aac04f0-351e-4a0f-ace5-3e61672afc16"

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "live_stream_id": "live-stream-id",
    },
    "virustotal_livehunt": {
        "token": "test-vt-token",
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
        "scope": "yara",
        "log_level": "error",
        "live_stream_id": "live-stream-id",
        "live_stream_listen_delete": True,
        "live_stream_no_dependencies": True,
    },
    "virustotal_livehunt": {
        "token": "test-vt-token",
        "notification_emails": '["user1@example.com", "user2@example.com"]',
        "shared_owners": '["user1", "user2"]',
    },
}


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict instead of env vars or `config.yml`."""

    class FakeConnectorSettings(ConnectorSettings):
        """Subclass of `ConnectorSettings` that loads the given dict."""

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(deepcopy(settings_dict))

    return FakeConnectorSettings()


def _without(settings_dict: dict, section: str, key: str) -> dict:
    """Return a copy of `settings_dict` without `section.key`."""
    copy = deepcopy(settings_dict)
    copy[section].pop(key)
    return copy


def test_settings_should_be_stream_connector_settings():
    """`ConnectorSettings` is the settings base class dedicated to `STREAM` connectors."""
    assert issubclass(ConnectorSettings, BaseStreamConnectorSettings) is True


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    """`ConnectorSettings` accepts a valid input."""
    settings = _build_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.virustotal_livehunt, BaseConfigModel) is True
    assert settings.virustotal_livehunt.token.get_secret_value() == "test-vt-token"


def test_settings_should_apply_defaults():
    """The minimal input yields the documented defaults."""
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "VirusTotal LiveHunts"
    assert settings.connector.scope == ["yara"]
    assert settings.connector.log_level == "error"
    assert settings.connector.live_stream_listen_delete is True
    assert settings.connector.live_stream_no_dependencies is True
    assert settings.virustotal_livehunt.notification_emails == "[]"
    assert settings.virustotal_livehunt.shared_owners == "[]"


def test_settings_should_default_connector_id():
    """Without `connector.id`, the default UUIDv4 of `settings.py` is used."""
    settings = _build_settings(_without(MINIMAL_VALID_SETTINGS_DICT, "connector", "id"))

    assert settings.connector.id == DEFAULT_CONNECTOR_ID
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
                "connector": {"id": 123, "live_stream_id": "live-stream-id"},
            },
            id="invalid_connector_id",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "connector", "live_stream_id"),
            id="missing_connector_live_stream_id",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "virustotal_livehunt", "token"),
            id="missing_virustotal_livehunt_token",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    """`ConnectorSettings` raises on an invalid input."""
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _build_settings(settings_dict)


@pytest.mark.parametrize("field", ["notification_emails", "shared_owners"])
@pytest.mark.parametrize(
    "value",
    [
        pytest.param('["a@example.com", "b@example.com"]', id="two_items"),
        pytest.param("['a@example.com']", id="single_quoted_item"),
        pytest.param("[]", id="empty_list"),
    ],
)
def test_settings_should_accept_list_literal_strings(field, value):
    """The list settings accept a list literal of strings and keep it as a string."""
    settings_dict = deepcopy(MINIMAL_VALID_SETTINGS_DICT)
    settings_dict["virustotal_livehunt"][field] = value

    settings = _build_settings(settings_dict)

    assert getattr(settings.virustotal_livehunt, field) == value


@pytest.mark.parametrize("field", ["notification_emails", "shared_owners"])
@pytest.mark.parametrize(
    "value",
    [
        pytest.param("a@example.com", id="bare_email"),
        pytest.param("", id="empty_string"),
        pytest.param('"a@example.com"', id="string_literal"),
        pytest.param("42", id="number_literal"),
        pytest.param('{"a": "b"}', id="dict_literal"),
        pytest.param("[1, 2]", id="list_of_numbers"),
        pytest.param('["a@example.com", 1]', id="mixed_list"),
    ],
)
def test_settings_should_raise_when_list_setting_is_not_a_list_of_strings(field, value):
    """A list setting that is not a list literal of strings fails at startup."""
    settings_dict = deepcopy(MINIMAL_VALID_SETTINGS_DICT)
    settings_dict["virustotal_livehunt"][field] = value

    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _build_settings(settings_dict)
