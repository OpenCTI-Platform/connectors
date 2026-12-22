import traceback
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


@pytest.mark.parametrize(
    "url", ["http://api.ipwho.org", "http://localhost:8080", "ftp://api.ipwho.org"]
)
def test_a_url_that_is_not_https_is_refused(url):
    with pytest.raises(ConfigValidationError):
        build_settings(
            {
                "opencti": OPENCTI,
                "ipwho": {"api_key": "test-key", "api_base_url": url},
            }
        )


def test_an_https_url_is_accepted():
    settings = build_settings(
        {
            "opencti": OPENCTI,
            "ipwho": {
                "api_key": "test-key",
                "api_base_url": "https://proxy.test/ipwho",
            },
        }
    )

    assert str(settings.ipwho.api_base_url) == "https://proxy.test/ipwho"


@pytest.mark.parametrize(
    "api_key", ["CANARY\nKEY", "CANARY-clé", "CANARY\u0007bell", "   "]
)
def test_a_rejected_api_key_is_not_in_the_start_up_error(api_key):
    """`main.py` prints the whole chain of the error: it must not hold the key."""
    with pytest.raises(ConfigValidationError) as raised:
        build_settings({"opencti": OPENCTI, "ipwho": {"api_key": api_key}})

    printed = "".join(traceback.format_exception(raised.value))
    assert "CANARY" not in printed
    assert api_key.strip() == "" or api_key.strip() not in printed
