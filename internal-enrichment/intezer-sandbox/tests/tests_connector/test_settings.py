from copy import deepcopy
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel
from internal_enrichment_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {},
    "intezer_sandbox": {
        "api_key": "test-api-key",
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
        "scope": "Artifact",
        "log_level": "info",
        "auto": True,
        "max_tlp": "TLP:GREEN",
    },
    "intezer_sandbox": {
        "api_key": "test-api-key",
        "family_color": "#000001",
        "malicious_color": "#000002",
        "trusted_color": "#000003",
        "unknown_color": "#000004",
        "suspicious_color": "#000005",
    },
}


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict instead of env vars or `config.yml`."""

    class FakeConnectorSettings(ConnectorSettings):
        """`ConnectorSettings` reading its config from `settings_dict`."""

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_settings_should_be_internal_enrichment_connector_settings():
    """`ConnectorSettings` uses the settings base class of `INTERNAL_ENRICHMENT` connectors."""
    assert issubclass(ConnectorSettings, BaseInternalEnrichmentConnectorSettings)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    """`ConnectorSettings` accepts a valid config dict."""
    settings = build_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.intezer_sandbox, BaseConfigModel) is True


def test_settings_should_parse_full_input():
    """Every value of a full config dict reaches the settings, with its type."""
    settings = build_settings(FULL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "connector-id"
    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["Artifact"]
    assert settings.connector.auto is True
    assert settings.connector.max_tlp == TLPLevel.GREEN
    assert settings.intezer_sandbox.api_key.get_secret_value() == "test-api-key"
    assert settings.intezer_sandbox.family_color == "#000001"
    assert settings.intezer_sandbox.malicious_color == "#000002"
    assert settings.intezer_sandbox.trusted_color == "#000003"
    assert settings.intezer_sandbox.unknown_color == "#000004"
    assert settings.intezer_sandbox.suspicious_color == "#000005"


def test_settings_should_apply_defaults():
    """The minimal config dict yields the documented defaults."""
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "IntezerSandbox"
    assert settings.connector.scope == ["Artifact"]
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.auto is False
    assert settings.connector.log_level == "error"
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert settings.intezer_sandbox.family_color == "#0059f7"
    assert settings.intezer_sandbox.malicious_color == "#d90e18"
    assert settings.intezer_sandbox.trusted_color == "#06c93a"
    assert settings.intezer_sandbox.unknown_color == "#ffff00"
    assert settings.intezer_sandbox.suspicious_color == "#f79e00"


def test_settings_should_default_connector_id():
    """Without `connector.id`, the settings use the UUIDv4 default of the connector."""
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "ed70b974-ca8e-48f9-8e4b-0af764296711"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "connector": {},
                "intezer_sandbox": {"api_key": "test-api-key"},
            },
            id="missing_opencti_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"id": 123456},
                "intezer_sandbox": {"api_key": "test-api-key"},
            },
            id="invalid_connector_id",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {},
                "intezer_sandbox": {},
            },
            id="missing_intezer_sandbox_api_key",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    """`ConnectorSettings` raises `ConfigValidationError` on an invalid config dict."""
    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)
    assert "Error validating configuration" in str(err)


def test_settings_should_migrate_deprecated_intezer_sandbox_max_tlp():
    """The deprecated `intezer_sandbox.max_tlp` (`INTEZER_SANDBOX_MAX_TLP`) migrates to `connector.max_tlp`."""
    # The SDK migration mutates the dict in place: never share nested dicts.
    settings_dict = deepcopy(MINIMAL_VALID_SETTINGS_DICT)
    settings_dict["intezer_sandbox"] = {"api_key": "test-api-key", "max_tlp": "TLP:RED"}

    with pytest.warns(UserWarning, match="intezer_sandbox.max_tlp"):
        settings = build_settings(settings_dict)

    assert settings.connector.max_tlp == TLPLevel.RED


def test_settings_should_prefer_connector_max_tlp_over_deprecated_one():
    """When both are set, `connector.max_tlp` wins over `intezer_sandbox.max_tlp`."""
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "connector": {"max_tlp": "TLP:GREEN"},
        "intezer_sandbox": {"api_key": "test-api-key", "max_tlp": "TLP:RED"},
    }

    with pytest.warns(UserWarning, match="Using only 'connector.max_tlp'"):
        settings = build_settings(settings_dict)

    assert settings.connector.max_tlp == TLPLevel.GREEN
