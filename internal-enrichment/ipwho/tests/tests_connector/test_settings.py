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


OPENCTI = {"url": "http://localhost:8080", "token": "test"}


def test_defaults():
    settings = build_settings({"opencti": OPENCTI, "ipwho": {"api_key": "test-key"}})

    assert settings.connector.name == "IPWho.org"
    assert settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.GREEN
    assert str(settings.ipwho.api_base_url) == "https://api.ipwho.org/"
    assert settings.ipwho.tlp_level == "clear"
    assert settings.ipwho.create_note is True


def test_api_key_is_secret(settings):
    assert "test-api-key" not in repr(settings.ipwho)
    assert "test-api-key" not in str(settings.ipwho.model_dump())
    assert settings.ipwho.api_key.get_secret_value() == "test-api-key"


def test_api_key_is_trimmed():
    settings = build_settings(
        {"opencti": OPENCTI, "ipwho": {"api_key": "  test-key\n"}}
    )

    assert settings.ipwho.api_key.get_secret_value() == "test-key"


@pytest.mark.parametrize("api_key", ["", "   ", "key with\nnewline", "clé"])
def test_unusable_api_key_raises(api_key):
    with pytest.raises(ConfigValidationError):
        build_settings({"opencti": OPENCTI, "ipwho": {"api_key": api_key}})


def test_missing_api_key_raises():
    with pytest.raises(ConfigValidationError):
        build_settings({"opencti": OPENCTI})
