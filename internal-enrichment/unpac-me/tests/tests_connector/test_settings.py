"""Settings (config-model) tests for the UnpacMe enrichment connector."""

from typing import Any

import pytest
from connector.settings import (
    ConnectorSettings,
    InternalEnrichmentConnectorConfig,
    UnpacMeConfig,
)
from connectors_sdk import BaseInternalEnrichmentConnectorSettings
from connectors_sdk.models.enums import TLPLevel
from pydantic import SecretStr, ValidationError

CONNECTOR_ID = "9b2a8e5e-0d0c-4a4e-9f8b-1f6a3c2e7d41"


def _fake_settings(unpac_me: dict[str, Any], connector: dict[str, Any] | None = None):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": connector or {},
                    "unpac_me": unpac_me,
                }
            )

    return FakeConnectorSettings


def test_api_key_is_secret():
    cfg = UnpacMeConfig(api_key="super_secret")
    assert isinstance(cfg.api_key, SecretStr)
    assert cfg.api_key.get_secret_value() == "super_secret"
    assert "super_secret" not in repr(cfg)


def test_api_key_is_required():
    with pytest.raises(ValidationError):
        UnpacMeConfig()


def test_unpac_me_defaults():
    cfg = UnpacMeConfig(api_key="key")
    assert cfg.user_agent == "UnpacMe OpenCTI Connector v1.0.0"
    assert cfg.private is False
    assert cfg.less_noise is False
    assert cfg.family_color == "#0059f7"
    assert cfg.tag_color == "#54483b"


def test_connector_defaults():
    cfg = InternalEnrichmentConnectorConfig()
    assert cfg.id == CONNECTOR_ID
    assert cfg.name == "UnpacMe"
    assert cfg.scope == ["Artifact"]
    assert cfg.auto is False
    assert cfg.log_level == "error"
    assert cfg.max_tlp == TLPLevel.AMBER


def test_only_opencti_and_api_key_are_required():
    settings = _fake_settings({"api_key": "key"})()

    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.scope == ["Artifact"]
    assert settings.unpac_me.api_key.get_secret_value() == "key"


def test_helper_config_serializes_scope_and_type():
    settings = _fake_settings({"api_key": "key"})()
    helper_config = settings.to_helper_config()

    assert helper_config["connector"]["type"] == "INTERNAL_ENRICHMENT"
    assert helper_config["connector"]["scope"] == "Artifact"


def test_deprecated_unpac_me_max_tlp_is_migrated_to_connector_max_tlp():
    # The deprecated `unpac_me.max_tlp` (`UNPAC_ME_MAX_TLP`) still works and
    # is moved to `connector.max_tlp` (`CONNECTOR_MAX_TLP`).
    settings_cls = _fake_settings({"api_key": "key", "max_tlp": "TLP:RED"})

    with pytest.warns(UserWarning, match="unpac_me.max_tlp"):
        settings = settings_cls()

    assert settings.connector.max_tlp == TLPLevel.RED
