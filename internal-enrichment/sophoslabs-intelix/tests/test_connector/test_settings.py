"""Settings (config-model) tests for the SophosLabs Intelix connector."""

from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import BaseInternalEnrichmentConnectorSettings
from connectors_sdk.models.enums import TLPLevel
from connectors_sdk.settings.exceptions import ConfigValidationError


def _settings(config: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(config)

    return FakeConnectorSettings()


def test_settings_should_use_internal_enrichment_settings_and_defaults():
    settings = _settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "intelix": {"client_id": "test-id", "client_secret": "test-secret"},
        }
    )

    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.name == "SophosLabs Intelix Lookup"
    assert settings.connector.scope == [
        "IPv4-Addr",
        "Url",
        "Domain-Name",
        "StixFile",
        "Artifact",
    ]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert settings.intelix.client_id == "test-id"
    assert settings.intelix.client_secret.get_secret_value() == "test-secret"
    assert "test-secret" not in repr(settings)
    assert str(settings.intelix.region_uri) == "https://us.api.labs.sophos.com/"


def test_settings_should_fail_without_credentials():
    with pytest.raises(ConfigValidationError):
        _settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "intelix": {},
            }
        )


def test_settings_should_reject_invalid_region_uri():
    with pytest.raises(ConfigValidationError):
        _settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "intelix": {
                    "client_id": "test-id",
                    "client_secret": "test-secret",
                    "region_uri": "not-a-url",
                },
            }
        )


def test_deprecated_intelix_prefixed_keys_are_migrated():
    with pytest.warns(UserWarning):
        settings = _settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "intelix": {
                    "intelix_client_id": "old-id",
                    "intelix_client_secret": "old-secret",
                    "intelix_region_uri": "https://de.api.labs.sophos.com",
                },
            }
        )

    assert settings.intelix.client_id == "old-id"
    assert settings.intelix.client_secret.get_secret_value() == "old-secret"
    assert str(settings.intelix.region_uri) == "https://de.api.labs.sophos.com/"


def test_helper_config_should_expose_connector_type_and_scope():
    settings = _settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "intelix": {"client_id": "test-id", "client_secret": "test-secret"},
        }
    )
    helper_config = settings.to_helper_config()

    assert helper_config["connector"]["type"] == "INTERNAL_ENRICHMENT"
    assert helper_config["connector"]["scope"] == (
        "IPv4-Addr,Url,Domain-Name,StixFile,Artifact"
    )
