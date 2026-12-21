from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel


def _fake_settings(settings_dict: dict[str, Any]) -> type[ConnectorSettings]:
    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "StixFile,Artifact",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:GREEN",
                },
                "cape_sandbox": {
                    "url": "https://cape.example.com/apiv2",
                    "token": "test-token",
                    "route": "internet",
                    "timeout": 120,
                    "enforce_timeout": True,
                    "priority": 3,
                    "try_extract": True,
                    "options": "procmemdump=1",
                    "less_noise": False,
                    "cooldown_time": 5,
                    "max_retries": 3,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "cape_sandbox": {"url": "https://cape.example.com/apiv2"},
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) accepts valid input.
    """
    # When: We create a ConnectorSettings instance with valid input data
    settings = _fake_settings(settings_dict)()

    # Then: The ConnectorSettings instance should be created successfully
    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.cape_sandbox, BaseConfigModel) is True


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:PORT", "token": "test-token"},
                "cape_sandbox": {"url": "https://cape.example.com/apiv2"},
            },
            id="invalid_opencti_url",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "cape_sandbox": {},
            },
            id="missing_cape_sandbox_url",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "cape_sandbox": {"url": "not-an-url"},
            },
            id="invalid_cape_sandbox_url",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "cape_sandbox": {
                    "url": "https://cape.example.com/apiv2",
                    "priority": 4,
                },
            },
            id="invalid_cape_sandbox_priority",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) raises on invalid input.
    """
    with pytest.raises(ConfigValidationError) as err:
        _fake_settings(settings_dict)()
    assert str("Error validating configuration") in str(err)


def test_settings_should_use_internal_enrichment_settings_and_defaults():
    """
    Test that `ConnectorSettings` is an internal enrichment settings class (as required by the catalog)
    and that only `OPENCTI_URL`, `OPENCTI_TOKEN` and `CAPE_SANDBOX_URL` are required.
    """
    settings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "cape_sandbox": {"url": "https://cape.example.com/apiv2"},
        }
    )()

    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.id == "de322616-1963-4d36-b529-95b814d7865d"
    assert settings.connector.name == "CAPEv2 Sandbox"
    assert settings.connector.scope == ["StixFile", "Artifact"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert str(settings.cape_sandbox.url) == "https://cape.example.com/apiv2"
    assert settings.cape_sandbox.token is None
    assert settings.cape_sandbox.route == "tor"
    assert settings.cape_sandbox.timeout == 300
    assert settings.cape_sandbox.enforce_timeout is False
    assert settings.cape_sandbox.priority == 1
    assert settings.cape_sandbox.try_extract is False
    assert (
        settings.cape_sandbox.options
        == "procmemdump=1,import_reconstruction=1,fake-rdtsc=1"
    )
    assert settings.cape_sandbox.less_noise is True
    assert settings.cape_sandbox.cooldown_time == 20
    assert settings.cape_sandbox.max_retries == 10


def test_settings_should_migrate_deprecated_cape_sandbox_max_tlp_to_connector_max_tlp():
    """
    Test that the deprecated `cape_sandbox.max_tlp` (`CAPE_SANDBOX_MAX_TLP`) is migrated
    to `connector.max_tlp` (`CONNECTOR_MAX_TLP`).
    """
    with pytest.warns(UserWarning, match="cape_sandbox.max_tlp"):
        settings = _fake_settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "cape_sandbox": {
                    "url": "https://cape.example.com/apiv2",
                    "max_tlp": "TLP:RED",
                },
            }
        )()

    assert settings.connector.max_tlp == TLPLevel.RED


def test_settings_should_prefer_connector_max_tlp_over_deprecated_cape_sandbox_max_tlp():
    """
    Test that `connector.max_tlp` (`CONNECTOR_MAX_TLP`) wins over the deprecated
    `cape_sandbox.max_tlp` (`CAPE_SANDBOX_MAX_TLP`) when both are set.
    """
    with pytest.warns(UserWarning, match="cape_sandbox.max_tlp"):
        settings = _fake_settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"max_tlp": "TLP:GREEN"},
                "cape_sandbox": {
                    "url": "https://cape.example.com/apiv2",
                    "max_tlp": "TLP:RED",
                },
            }
        )()

    assert settings.connector.max_tlp == TLPLevel.GREEN
