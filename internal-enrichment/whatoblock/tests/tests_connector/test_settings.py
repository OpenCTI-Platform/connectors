from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel


def fake_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """`ConnectorSettings` read from `settings_dict` instead of the environment and `config.yml`."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_settings_should_be_internal_enrichment_connector_settings():
    assert issubclass(ConnectorSettings, BaseInternalEnrichmentConnectorSettings)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "IPv4-Addr",
                    "log_level": "error",
                    "auto": False,
                    "max_tlp": "TLP:GREEN",
                },
                "whatoblock": {
                    "api_base_url": "https://api.example.com",
                    "api_key": "test-api-key",
                    "suspicious_indicators": True,
                    "update_earlier_results": False,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "whatoblock": {"api_key": "test-api-key"},
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = fake_settings(settings_dict)
    assert isinstance(settings.opencti, BaseConfigModel)
    assert isinstance(settings.connector, BaseConfigModel)
    assert isinstance(settings.whatoblock, BaseConfigModel)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:PORT", "token": "test-token"},
                "whatoblock": {"api_key": "test-api-key"},
            },
            id="invalid_opencti_url",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "whatoblock": {},
            },
            id="missing_whatoblock_api_key",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "whatoblock": {"api_key": "test-api-key", "api_base_url": "not a url"},
            },
            id="invalid_whatoblock_api_base_url",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "whatoblock": {
                    "api_key": "test-api-key",
                    "api_base_url": "http://api.whatoblock.com",
                },
            },
            id="plain_http_whatoblock_api_base_url",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        fake_settings(settings_dict)
    assert "Error validating configuration" in str(err)


def test_settings_defaults():
    settings = fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "whatoblock": {"api_key": "test-api-key"},
        }
    )
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.name == "whatoblock IP Intelligence"
    assert settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert str(settings.whatoblock.api_base_url) == "https://api.whatoblock.com/"
    assert settings.whatoblock.suspicious_indicators is False
    assert settings.whatoblock.update_earlier_results is True
    assert "test-api-key" not in repr(settings)


@pytest.mark.parametrize(
    "url", ["http://localhost:8000", "http://127.0.0.1:8000", "http://[::1]:8000"]
)
def test_settings_accept_plain_http_on_a_loopback_address(url):
    settings = fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "whatoblock": {"api_key": "test-api-key", "api_base_url": url},
        }
    )
    assert settings.whatoblock.api_base_url.scheme == "http"
