from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_settings_are_internal_enrichment_settings():
    assert issubclass(ConnectorSettings, BaseInternalEnrichmentConnectorSettings)


def test_minimal_settings_need_no_api_key():
    settings = build_settings(
        {"opencti": {"url": "http://localhost:8080", "token": "test-token"}}
    )
    assert settings.vpndetection.api_key is None
    assert str(settings.vpndetection.api_base_url) == "https://api.vpndetection.io/"
    assert settings.vpndetection.tlp_level == "clear"
    assert settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]
    assert settings.connector.max_tlp == TLPLevel.GREEN
    assert settings.connector.auto is False


def test_full_settings():
    settings = build_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "connector": {"scope": "IPv4-Addr", "auto": True, "max_tlp": "TLP:AMBER"},
            "vpndetection": {
                "api_base_url": "https://api.example.com",
                "api_key": "test-api-key",
                "tlp_level": "amber",
            },
        }
    )
    assert settings.vpndetection.api_key.get_secret_value() == "test-api-key"
    assert settings.connector.scope == ["IPv4-Addr"]


def test_invalid_tlp_level_is_refused():
    with pytest.raises(ConfigValidationError):
        build_settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "vpndetection": {"tlp_level": "purple"},
            }
        )
