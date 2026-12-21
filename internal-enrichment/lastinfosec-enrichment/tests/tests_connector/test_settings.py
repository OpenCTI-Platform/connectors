from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "lastinfosec": {
        "api_key_cti": "test-api-key",
    },
}


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict instead of env/config vars."""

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
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "StixFile,Url",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:GREEN",
                },
                "lastinfosec": {
                    "api_key_cti": "test-api-key",
                },
                "proxy": {
                    "http": "http://proxy.local:3128",
                    "https": "http://proxy.local:3129",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = build_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel)
    assert isinstance(settings.connector, BaseConfigModel)
    assert isinstance(settings.lastinfosec, BaseConfigModel)
    assert isinstance(settings.proxy, BaseConfigModel)


def test_settings_should_apply_defaults():
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "LastInfoSec Enrichment"
    assert settings.connector.scope == ["StixFile", "Domain-Name", "Hostname", "Url"]
    assert settings.connector.log_level == "error"
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert settings.lastinfosec.api_key_cti.get_secret_value() == "test-api-key"
    assert settings.proxy.http is None
    assert settings.proxy.https is None


def test_settings_should_default_connector_id():
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "c3d02f31-3974-4a75-8ff6-487ce6cf1c75"
    assert UUID(settings.connector.id).version == 4


def test_settings_should_migrate_legacy_api_key():
    settings_dict = {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "config": {"lis_apikey_cti": "legacy-api-key"},
    }

    with pytest.warns(UserWarning, match="config.lis_apikey_cti"):
        settings = build_settings(settings_dict)

    assert settings.lastinfosec.api_key_cti.get_secret_value() == "legacy-api-key"


def test_settings_should_prefer_new_api_key_over_legacy_one():
    settings_dict = {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "config": {"lis_apikey_cti": "legacy-api-key"},
        "lastinfosec": {"api_key_cti": "new-api-key"},
    }

    with pytest.warns(UserWarning, match="Using only 'lastinfosec.api_key_cti'"):
        settings = build_settings(settings_dict)

    assert settings.lastinfosec.api_key_cti.get_secret_value() == "new-api-key"


def test_settings_should_migrate_legacy_proxy():
    settings_dict = {
        "opencti": {
            "url": "http://localhost:8080",
            "token": "test-token",
            "proxy_http": "http://legacy.local:3128",
            "proxy_https": "http://legacy.local:3129",
        },
        "lastinfosec": {"api_key_cti": "test-api-key"},
    }

    with pytest.warns(UserWarning, match="opencti.proxy_http"):
        settings = build_settings(settings_dict)

    assert settings.proxy.http == "http://legacy.local:3128"
    assert settings.proxy.https == "http://legacy.local:3129"


def test_settings_should_use_new_proxy():
    settings = build_settings(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "proxy": {
                "http": "http://new.local:3128",
                "https": "http://new.local:3129",
            },
        }
    )

    assert settings.proxy.http == "http://new.local:3128"
    assert settings.proxy.https == "http://new.local:3129"


def test_settings_should_prefer_new_proxy_over_legacy_one():
    settings_dict = {
        "opencti": {
            "url": "http://localhost:8080",
            "token": "test-token",
            "proxy_http": "http://legacy.local:3128",
            "proxy_https": "http://legacy.local:3129",
        },
        "lastinfosec": {"api_key_cti": "test-api-key"},
        "proxy": {"http": "http://new.local:3128"},
    }

    with pytest.warns(UserWarning, match="Using only 'proxy.http'"):
        settings = build_settings(settings_dict)

    assert settings.proxy.http == "http://new.local:3128"
    assert settings.proxy.https == "http://legacy.local:3129"


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "lastinfosec": {"api_key_cti": "test-api-key"},
            },
            id="missing_opencti_token",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"id": 123},
            },
            id="invalid_connector_id",
        ),
        pytest.param(
            {"opencti": {"url": "http://localhost:8080", "token": "test-token"}},
            id="missing_lastinfosec_api_key_cti",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)
    assert "Error validating configuration" in str(err)
