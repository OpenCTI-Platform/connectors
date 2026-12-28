from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict instead of config.yml / .env / env vars."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


MINIMAL_SETTINGS = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "assemblyline": {
        "url": "https://assemblyline.example.com",
        "user": "admin",
        "apikey": "test-api-key",
    },
}


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "Artifact",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:GREEN",
                },
                "assemblyline": {
                    "url": "https://assemblyline.example.com",
                    "user": "admin",
                    "apikey": "test-api-key",
                    "verify_ssl": False,
                    "submission_profile": "static",
                    "classification": "TLP:A",
                    "timeout": 300,
                    "force_resubmit": True,
                    "max_file_size_mb": 5.5,
                    "include_suspicious": True,
                    "create_attack_patterns": False,
                    "create_malware_analysis": False,
                    "create_observables": False,
                    "sequential_mode": False,
                    "poll_interval": 10,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_SETTINGS, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build_settings(settings_dict)

    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert isinstance(settings.opencti, BaseConfigModel)
    assert isinstance(settings.connector, BaseConfigModel)
    assert isinstance(settings.assemblyline, BaseConfigModel)


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_SETTINGS)

    assert settings.connector.id == "c1d327f4-ce1e-4994-bc4c-3b2e6fd238ba"
    assert settings.connector.name == "AssemblyLine"
    assert settings.connector.scope == ["Artifact", "StixFile"]
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.max_tlp == TLPLevel.AMBER

    assemblyline = settings.assemblyline
    assert assemblyline.verify_ssl is True
    assert assemblyline.submission_profile == "static_with_dynamic"
    assert assemblyline.classification == "TLP:C"
    assert assemblyline.timeout == 600
    assert assemblyline.force_resubmit is False
    assert assemblyline.max_file_size_mb == 1
    assert assemblyline.include_suspicious is False
    assert assemblyline.create_attack_patterns is True
    assert assemblyline.create_malware_analysis is True
    assert assemblyline.create_observables is True
    assert assemblyline.sequential_mode is True
    assert assemblyline.poll_interval == 30


@pytest.mark.parametrize(
    "value, expected",
    [("true", True), ("false", False), ("1", True), ("0", False)],
)
def test_settings_should_coerce_boolean_strings(value, expected):
    settings = _build_settings(
        {
            **MINIMAL_SETTINGS,
            "assemblyline": {**MINIMAL_SETTINGS["assemblyline"], "verify_ssl": value},
        }
    )

    assert settings.assemblyline.verify_ssl is expected


def test_settings_should_migrate_deprecated_max_tlp():
    settings = _build_settings(
        {
            **MINIMAL_SETTINGS,
            "assemblyline": {
                **MINIMAL_SETTINGS["assemblyline"],
                "max_tlp": "TLP:RED",
            },
        }
    )

    assert settings.connector.max_tlp == TLPLevel.RED


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param({}, "opencti", id="empty_settings_dict"),
        pytest.param(
            {"opencti": MINIMAL_SETTINGS["opencti"]},
            "assemblyline",
            id="missing_assemblyline_section",
        ),
        pytest.param(
            {
                "opencti": MINIMAL_SETTINGS["opencti"],
                "assemblyline": {"url": "https://al.example.com", "user": "admin"},
            },
            "assemblyline.apikey",
            id="missing_assemblyline_apikey",
        ),
        pytest.param(
            {
                **MINIMAL_SETTINGS,
                "assemblyline": {
                    **MINIMAL_SETTINGS["assemblyline"],
                    "poll_interval": 0,
                },
            },
            "assemblyline.poll_interval",
            id="poll_interval_below_minimum",
        ),
        pytest.param(
            {
                **MINIMAL_SETTINGS,
                "assemblyline": {
                    **MINIMAL_SETTINGS["assemblyline"],
                    "submission_profile": "bogus",
                },
            },
            "assemblyline.submission_profile",
            id="invalid_submission_profile",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    with pytest.raises(ConfigValidationError) as err:
        _build_settings(settings_dict)

    assert str("Error validating configuration.") in str(err)
