"""Settings (config-model) tests for the Metras Enrichment connector."""

from typing import Any

import pytest
from connector.settings import (
    ConnectorSettings,
    InternalEnrichmentConnectorConfig,
    MetrasConfig,
)
from connectors_sdk import BaseInternalEnrichmentConnectorSettings
from connectors_sdk.models.enums import TLPLevel
from pydantic import SecretStr


def test_api_key_is_secret():
    cfg = MetrasConfig(api_key="super-secret-key")
    assert isinstance(cfg.api_key, SecretStr)
    assert cfg.api_key.get_secret_value() == "super-secret-key"
    assert "super-secret-key" not in repr(cfg)


def test_connector_max_tlp_default_is_amber_strict():
    # The connector keeps its historical default (amber+strict) instead of the
    # SDK default (TLP:AMBER).
    cfg = InternalEnrichmentConnectorConfig(id="a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d")
    assert cfg.max_tlp == TLPLevel.AMBER_STRICT


def test_deprecated_metras_max_tlp_is_migrated_to_connector_max_tlp():
    # The deprecated `metras.max_tlp` (`METRAS_MAX_TLP`) still works, in its
    # historical lowercase form, and is moved to `connector.max_tlp`
    # (`CONNECTOR_MAX_TLP`).
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"},
                    "metras": {"api_key": "k", "max_tlp": "red"},
                }
            )

    with pytest.warns(UserWarning, match="metras.max_tlp"):
        settings = FakeConnectorSettings()

    assert settings.connector.max_tlp == TLPLevel.RED


def test_scope_parses_comma_string():
    # ListFromString turns "A,B" into ["A","B"]. `id` is required by the SDK base
    # config (supplied at runtime via CONNECTOR_ID).
    cfg = InternalEnrichmentConnectorConfig(
        id="a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", scope="IPv4-Addr, StixFile"
    )
    assert cfg.scope == ["IPv4-Addr", "StixFile"]


def test_settings_should_use_internal_enrichment_settings_and_defaults():
    # `ConnectorSettings` is an internal enrichment settings class (as required
    # by the catalog) and the optional settings fall back to their defaults.
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"},
                    "metras": {"api_key": "test-api-key"},
                }
            )

    settings = FakeConnectorSettings()

    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.name == "Metras-Enrichment"
    assert settings.connector.scope == ["IPv4-Addr", "StixFile"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER_STRICT
    assert str(settings.metras.api_base_url) == "https://api.metras.sa/api"
    assert settings.metras.api_key.get_secret_value() == "test-api-key"
    assert settings.metras.verify_ssl is True


def test_settings_should_prefer_connector_max_tlp_over_deprecated_metras_max_tlp():
    # When both are set, `connector.max_tlp` (`CONNECTOR_MAX_TLP`) wins over the
    # deprecated `metras.max_tlp` (`METRAS_MAX_TLP`).
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {
                        "id": "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d",
                        "max_tlp": "TLP:GREEN",
                    },
                    "metras": {"api_key": "k", "max_tlp": "TLP:RED"},
                }
            )

    with pytest.warns(UserWarning, match="metras.max_tlp"):
        settings = FakeConnectorSettings()

    assert settings.connector.max_tlp == TLPLevel.GREEN
