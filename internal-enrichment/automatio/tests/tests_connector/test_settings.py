import json
import os
import re
import traceback
from pathlib import Path

import pytest
from conftest import build_settings
from connector import ConnectorSettings
from connector.settings import AutomatioConfig
from connectors_sdk import ConfigValidationError
from connectors_sdk.models.enums import TLPLevel

ENV = {
    "OPENCTI_URL": "http://localhost:8080",
    "OPENCTI_TOKEN": "test-token",
    "AUTOMATIO_API_KEY": "env-test-key",
}


@pytest.fixture
def env(monkeypatch):
    """Only the required variables, as the container receives them."""
    for name in list(os.environ):
        if name.startswith(("OPENCTI_", "CONNECTOR_", "AUTOMATIO_")):
            monkeypatch.delenv(name)
    for name, value in ENV.items():
        monkeypatch.setenv(name, value)
    return monkeypatch


def test_defaults(env):
    settings = ConnectorSettings()

    assert settings.connector.name == "Automatio"
    assert settings.connector.scope == ["Url", "Domain-Name", "Hostname"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.GREEN
    assert str(settings.automatio.api_base_url) == "https://automatio.ai/"
    assert settings.automatio.api_key.get_secret_value() == "env-test-key"
    assert settings.automatio.tlp_level == "clear"
    assert settings.automatio.take_screenshot is True
    assert settings.automatio.max_text_length == 5000
    assert settings.automatio.screenshot_hosts == [
        "ue3kcebnzhso5m0y.public.blob.vercel-storage.com"
    ]


def test_options_from_environment_variables(env):
    env.setenv("AUTOMATIO_API_KEY", "  env-test-key\n")
    env.setenv("AUTOMATIO_API_BASE_URL", "https://proxy.test/automatio")
    env.setenv("AUTOMATIO_TAKE_SCREENSHOT", "false")
    env.setenv("AUTOMATIO_MAX_TEXT_LENGTH", "100")
    env.setenv("AUTOMATIO_SCREENSHOT_HOSTS", "Proxy.test, storage.test:8443")

    options = ConnectorSettings().automatio

    assert options.api_key.get_secret_value() == "env-test-key"
    assert str(options.api_base_url) == "https://proxy.test/automatio"
    assert options.take_screenshot is False
    assert options.max_text_length == 100
    assert options.screenshot_hosts == ["proxy.test", "storage.test:8443"]


def test_the_api_key_is_secret(settings):
    assert "test-api-key" not in repr(settings.automatio)
    assert "test-api-key" not in str(settings.automatio.model_dump())


def test_a_missing_api_key_stops_the_start_up(env):
    env.delenv("AUTOMATIO_API_KEY")

    with pytest.raises(ConfigValidationError):
        ConnectorSettings()


@pytest.mark.parametrize("key", ["", "   ", "CANARY\nKEY", "CANARY-clé"])
def test_a_bad_key_stops_the_start_up_and_is_not_printed(env, key):
    env.setenv("AUTOMATIO_API_KEY", key)

    with pytest.raises(ConfigValidationError) as raised:
        ConnectorSettings()

    assert "CANARY" not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize(
    "name, value",
    [
        ("AUTOMATIO_API_BASE_URL", "http://automatio.ai"),
        ("AUTOMATIO_API_BASE_URL", "https://proxy.test/?a=b"),
        ("AUTOMATIO_API_BASE_URL", "https://proxy.test/#a"),
        ("AUTOMATIO_MAX_TEXT_LENGTH", "99"),
        ("AUTOMATIO_MAX_TEXT_LENGTH", "50001"),
        ("AUTOMATIO_TLP_LEVEL", "purple"),
        ("AUTOMATIO_SCREENSHOT_HOSTS", "https://storage.test"),
        ("AUTOMATIO_SCREENSHOT_HOSTS", "*.storage.test"),
        ("AUTOMATIO_SCREENSHOT_HOSTS", "user@storage.test"),
    ],
)
def test_a_bad_option_stops_the_start_up(env, name, value):
    env.setenv(name, value)

    with pytest.raises(ConfigValidationError):
        ConnectorSettings()


def test_settings_from_a_file(settings):
    assert settings.connector.id == "connector-id"
    assert build_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test"},
            "automatio": {"api_key": "test-key"},
        }
    ).connector.scope == ["Url", "Domain-Name", "Hostname"]


SCHEMA = Path(__file__).parents[2] / "__metadata__" / "connector_config_schema.json"


@pytest.mark.parametrize(
    "schema",
    [
        AutomatioConfig.model_json_schema()["properties"]["api_base_url"],
        json.loads(SCHEMA.read_text())["properties"]["AUTOMATIO_API_BASE_URL"],
    ],
    ids=["settings", "committed catalog schema"],
)
def test_the_schema_shows_that_the_base_url_must_be_https(schema):
    assert re.search(schema["pattern"], "https://automatio.ai/")
    assert not re.search(schema["pattern"], "http://automatio.ai")
    assert not re.search(schema["pattern"], "https://proxy.test/?a=b")
