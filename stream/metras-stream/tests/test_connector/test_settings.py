"""Settings (config-model) tests for the Metras Stream connector."""

import pytest
from connector.settings import ConnectorSettings, MetrasConfig
from connectors_sdk import BaseStreamConnectorSettings
from pydantic import SecretStr


@pytest.fixture
def stream_env(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "test-token")
    monkeypatch.setenv("CONNECTOR_LIVE_STREAM_ID", "live-stream-id")
    monkeypatch.setenv("METRAS_API_KEY", "test-api-key")


def test_settings_inherit_stream_base():
    assert issubclass(ConnectorSettings, BaseStreamConnectorSettings)


def test_settings_from_env(stream_env):
    settings = ConnectorSettings()
    assert settings.connector.type == "STREAM"
    assert settings.connector.live_stream_id == "live-stream-id"
    assert settings.connector.name == "Metras-Stream"
    assert settings.metras.api_key.get_secret_value() == "test-api-key"


def test_helper_config_sets_stream_type(stream_env):
    helper_config = ConnectorSettings().to_helper_config()
    assert helper_config["connector"]["type"] == "STREAM"
    assert helper_config["connector"]["live_stream_id"] == "live-stream-id"


def test_api_key_is_secret():
    cfg = MetrasConfig(api_key="super-secret-key")
    assert isinstance(cfg.api_key, SecretStr)
    assert cfg.api_key.get_secret_value() == "super-secret-key"
    assert "super-secret-key" not in repr(cfg)


def test_stream_defaults():
    cfg = MetrasConfig(api_key="k")
    assert cfg.verify_ssl is True
    assert cfg.blocklist_action == "ALERT"
    assert cfg.blocklist_platform == "windows"
    assert cfg.blocklist_severity == "Medium"
