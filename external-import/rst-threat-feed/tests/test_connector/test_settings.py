from typing import Any
from uuid import UUID

import pytest
from connector import ConnectorSettings
from connectors_sdk import ConfigValidationError


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "RST Threat Feed",
                    "scope": "application/json",
                    "log_level": "error",
                    "duration_period": "PT24H",
                },
                "rst_threat_feed": {
                    "baseurl": "http://test.com",
                    "apikey": "test-api-key",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"id": "connector-id", "scope": "application/json"},
                "rst_threat_feed": {
                    "baseurl": "http://test.com",
                    "apikey": "test-api-key",
                },
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict: dict[str, Any]):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    settings = FakeConnectorSettings()

    assert settings.opencti is not None
    assert settings.connector is not None
    assert settings.rst_threat_feed is not None


def test_settings_migrates_hyphen_namespace_and_legacy_interval():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {
                        "id": "connector-id",
                        "scope": "application/json",
                    },
                    "rst-threat-feed": {
                        "baseurl": "http://test.com",
                        "apikey": "test-api-key",
                        "interval": 3600,
                        "create_mitre_ttp": True,
                    },
                }
            )

    with pytest.warns(UserWarning):
        settings = FakeConnectorSettings()
    assert settings.rst_threat_feed.apikey.get_secret_value() == "test-api-key"
    assert settings.rst_threat_feed.create_mitre_ttps is True
    assert settings.connector.duration_period.total_seconds() == 3600


def test_settings_defaults_legacy_connector_id_and_allows_override():
    class DefaultIdSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"scope": "application/json"},
                    "rst_threat_feed": {"apikey": "test-api-key"},
                }
            )

    settings = DefaultIdSettings()
    assert settings.connector.id == "c17be91c-4879-4f17-8091-6fd8ad2b99ab"
    assert UUID(settings.connector.id).version == 4
    assert not hasattr(settings.connector, "update_existing_data")


def test_settings_canonical_duration_period_wins_over_legacy_interval():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {
                        "scope": "application/json",
                        "duration_period": "PT6H",
                    },
                    "rst_threat_feed": {
                        "apikey": "test-api-key",
                        "interval": 3600,
                    },
                }
            )

    with pytest.warns(UserWarning, match="Using only 'connector.duration_period'"):
        settings = FakeConnectorSettings()
    assert settings.connector.duration_period.total_seconds() == 6 * 3600


def test_settings_migrates_legacy_env_vars(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "test-token")
    monkeypatch.setenv("CONNECTOR_SCOPE", "application/json")
    monkeypatch.setenv("RST_THREAT_FEED_APIKEY", "test-api-key")
    monkeypatch.setenv("RST_THREAT_FEED_CREATE_MITRE_TTP", "true")
    monkeypatch.setenv("RST_THREAT_FEED_INTERVAL", "1800")
    monkeypatch.delenv("CONNECTOR_DURATION_PERIOD", raising=False)
    monkeypatch.delenv("RST_THREAT_FEED_CREATE_MITRE_TTPS", raising=False)

    with pytest.warns(UserWarning):
        settings = ConnectorSettings()

    assert settings.connector.id == "c17be91c-4879-4f17-8091-6fd8ad2b99ab"
    assert settings.rst_threat_feed.create_mitre_ttps is True
    assert settings.connector.duration_period.total_seconds() == 1800


def test_settings_canonical_duration_env_var_wins_over_legacy_interval(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", "http://localhost:8080")
    monkeypatch.setenv("OPENCTI_TOKEN", "test-token")
    monkeypatch.setenv("CONNECTOR_SCOPE", "application/json")
    monkeypatch.setenv("CONNECTOR_DURATION_PERIOD", "PT4H")
    monkeypatch.setenv("RST_THREAT_FEED_APIKEY", "test-api-key")
    monkeypatch.setenv("RST_THREAT_FEED_INTERVAL", "1800")

    with pytest.warns(UserWarning, match="Using only 'connector.duration_period'"):
        settings = ConnectorSettings()

    assert settings.connector.duration_period.total_seconds() == 4 * 3600


def test_settings_network_traffic_patterns_defaults_to_skip():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id", "scope": "application/json"},
                    "rst_threat_feed": {
                        "baseurl": "http://test.com",
                        "apikey": "test-api-key",
                    },
                }
            )

    settings = FakeConnectorSettings()
    assert settings.rst_threat_feed.create_network_traffic_patterns == "skip"


@pytest.mark.parametrize("mode", ["skip", "add", "replace"])
def test_settings_accepts_network_traffic_pattern_modes(mode: str):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id", "scope": "application/json"},
                    "rst_threat_feed": {
                        "baseurl": "http://test.com",
                        "apikey": "test-api-key",
                        "create_network_traffic_patterns": mode,
                    },
                }
            )

    settings = FakeConnectorSettings()
    assert settings.rst_threat_feed.create_network_traffic_patterns == mode


def test_settings_rejects_unknown_network_traffic_pattern_mode():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id", "scope": "application/json"},
                    "rst_threat_feed": {
                        "baseurl": "http://test.com",
                        "apikey": "test-api-key",
                        "create_network_traffic_patterns": "both",
                    },
                }
            )

    with pytest.raises((ConfigValidationError, ValueError)):
        FakeConnectorSettings()


def test_settings_requires_api_key():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id", "scope": "application/json"},
                    "rst_threat_feed": {"baseurl": "http://test.com", "apikey": ""},
                }
            )

    with pytest.raises((ConfigValidationError, ValueError)):
        FakeConnectorSettings()
