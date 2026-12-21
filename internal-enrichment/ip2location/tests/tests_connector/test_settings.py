from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import ConfigValidationError
from connectors_sdk.models.enums import TLPLevel


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_defaults():
    settings = build_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test"},
            "ip2location": {"api_key": "test-api-key"},
        }
    )

    assert settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert str(settings.ip2location.api_base_url) == "https://api.ip2location.io/"
    assert settings.ip2location.tlp_level == "clear"
    assert settings.ip2location.create_labels is True
    assert settings.ip2location.create_note is True


def test_api_key_is_secret(settings):
    assert "test-api-key" not in repr(settings.ip2location)
    assert settings.ip2location.api_key.get_secret_value() == "test-api-key"


def test_missing_api_key_raises():
    with pytest.raises(ConfigValidationError):
        build_settings({"opencti": {"url": "http://localhost:8080", "token": "test"}})
