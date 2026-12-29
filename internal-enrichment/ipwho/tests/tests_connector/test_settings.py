import json
import re
import traceback
from pathlib import Path
from typing import Any

import pytest
from connector import ConnectorSettings
from connector.settings import IPWhoConfig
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


@pytest.mark.parametrize(
    "url",
    [
        "https://proxy.test/ipwho?mode=geo",
        "https://proxy.test/ipwho?",
        "https://proxy.test/ipwho#section",
        "https://proxy.test/ipwho#",
        "https://api.ipwho.org/?apiKey=x",
        "https://proxy.test/ipwho?mode=geo#section",
    ],
)
def test_a_url_with_a_query_string_or_a_fragment_is_refused(url):
    """The SDK client appends `/` to the whole base URL and then the path, so the
    prefix of `https://proxy.test/ipwho?mode=geo` would be lost."""
    with pytest.raises(ConfigValidationError):
        build_settings(
            {
                "opencti": OPENCTI,
                "ipwho": {"api_key": "test-key", "api_base_url": url},
            }
        )


@pytest.mark.parametrize(
    "url",
    ["https://api.ipwho.org", "https://proxy.test/ipwho/", "https://h.test:8443/a/b"],
)
def test_a_plain_https_url_is_accepted(url):
    settings = build_settings(
        {"opencti": OPENCTI, "ipwho": {"api_key": "test-key", "api_base_url": url}}
    )

    assert str(settings.ipwho.api_base_url).startswith("https://")


# The SDK loader hands the model plain strings (the field validators still receive
# the converted types). These tests build `ConnectorSettings()` the way the
# container does, from real environment variables, with no stub.

ENV = {
    "OPENCTI_URL": "http://localhost:8080",
    "OPENCTI_TOKEN": "test-token",
    "IPWHO_API_KEY": "env-test-key",
}


@pytest.fixture
def env(monkeypatch):
    import os

    for name in list(os.environ):
        if name.startswith(("OPENCTI_", "CONNECTOR_", "IPWHO_")):
            monkeypatch.delenv(name)
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)
    return monkeypatch


def test_settings_from_environment_variables(env):
    settings = ConnectorSettings()

    assert settings.ipwho.api_key.get_secret_value() == "env-test-key"
    assert str(settings.ipwho.api_base_url) == "https://api.ipwho.org/"


def test_a_key_and_a_url_from_environment_variables_are_validated(env):
    env.setenv("IPWHO_API_KEY", "  env-test-key\n")
    env.setenv("IPWHO_API_BASE_URL", "https://proxy.test/ipwho")

    settings = ConnectorSettings()

    assert settings.ipwho.api_key.get_secret_value() == "env-test-key"
    assert str(settings.ipwho.api_base_url) == "https://proxy.test/ipwho"


@pytest.mark.parametrize(
    "url",
    [
        "http://api.ipwho.org",
        "https://proxy.test/ipwho?mode=geo",
        "https://proxy.test/ipwho#section",
    ],
)
def test_a_bad_url_from_an_environment_variable_stops_the_start_up(env, url):
    env.setenv("IPWHO_API_BASE_URL", url)

    with pytest.raises(ConfigValidationError):
        ConnectorSettings()


@pytest.mark.parametrize("key", ["", "   ", "CANARY\nKEY", "CANARY-clé"])
def test_a_bad_key_from_an_environment_variable_stops_the_start_up_without_the_key(
    env, key
):
    env.setenv("IPWHO_API_KEY", key)

    with pytest.raises(ConfigValidationError) as raised:
        ConnectorSettings()

    assert "CANARY" not in "".join(traceback.format_exception(raised.value))


# The catalog schema is generated from these settings: it must show the rule.

SCHEMA = Path(__file__).parents[2] / "__metadata__" / "connector_config_schema.json"


@pytest.mark.parametrize(
    "schema",
    [
        IPWhoConfig.model_json_schema()["properties"]["api_base_url"],
        json.loads(SCHEMA.read_text())["properties"]["IPWHO_API_BASE_URL"],
    ],
    ids=["settings", "committed catalog schema"],
)
def test_the_schema_shows_that_the_base_url_must_be_https(schema):
    pattern = schema["pattern"]

    assert re.search(pattern, "https://api.ipwho.org/")
    assert re.search(pattern, "https://proxy.test/ipwho")
    assert not re.search(pattern, "http://api.ipwho.org")
    assert not re.search(pattern, "https://proxy.test/ipwho?mode=geo")
    assert not re.search(pattern, "https://proxy.test/ipwho#section")
    assert "https://" in schema["description"]
