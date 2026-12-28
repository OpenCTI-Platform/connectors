from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import BaseConfigModel, ConfigValidationError
from connectors_sdk.models.enums import TLPLevel


def _fake_settings(settings_dict: dict[str, Any]) -> type[ConnectorSettings]:
    class FakeConnectorSettings(ConnectorSettings):
        """Load a fake config dict instead of config.yml, .env or env vars."""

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
                    "scope": "IPv4-Addr,Email-Addr",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:RED",
                },
                "ipqs": {
                    "private_key": "test-private-key",
                    "base_url": "https://ipqs.example.com/api/json",
                    "ip_add_relationships": True,
                    "domain_add_relationships": True,
                    "default_tlp": "TLP:GREEN",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "ipqs": {"private_key": "test-private-key"},
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    # Given: Valid input
    FakeConnectorSettings = _fake_settings(settings_dict)

    # When: We create a ConnectorSettings instance with valid input data
    settings = FakeConnectorSettings()

    # Then: The ConnectorSettings instance should be created successfully
    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.ipqs, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    # Given: Only the required fields
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "ipqs": {"private_key": "test-private-key"},
        }
    )

    # When: We create a ConnectorSettings instance
    settings = FakeConnectorSettings()

    # Then: The defaults of the former configuration apply
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.id == "f932fb5c-0d73-4aaf-8886-9703af64ef92"
    assert settings.connector.name == "IPQS Fraud and Risk Scoring"
    assert settings.connector.scope == [
        "IPv4-Addr",
        "Email-Addr",
        "Phone-Number",
        "Domain-Name",
        "Url",
        "User-Account",
        "Artifact",
    ]
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert settings.ipqs.private_key.get_secret_value() == "test-private-key"
    assert settings.ipqs.base_url == "https://ipqualityscore.com/api/json"
    assert settings.ipqs.ip_add_relationships is False
    assert settings.ipqs.domain_add_relationships is False
    assert settings.ipqs.default_tlp == "TLP:CLEAR"


def test_settings_should_normalize_default_tlp():
    # Given: A default TLP without prefix, in lower case
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "ipqs": {"private_key": "test-private-key", "default_tlp": "amber+strict"},
        }
    )

    # When: We create a ConnectorSettings instance
    settings = FakeConnectorSettings()

    # Then: The marking is normalized to the TLP:LEVEL form
    assert settings.ipqs.default_tlp == "TLP:AMBER+STRICT"


def test_settings_should_migrate_deprecated_max_tlp():
    # Given: The deprecated IPQS_MAX_TLP variable
    FakeConnectorSettings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "ipqs": {"private_key": "test-private-key", "max_tlp": "TLP:RED"},
        }
    )

    # When: We create a ConnectorSettings instance
    with pytest.warns(UserWarning):
        settings = FakeConnectorSettings()

    # Then: The value is moved to CONNECTOR_MAX_TLP
    assert settings.connector.max_tlp == TLPLevel.RED


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param({}, "settings", id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "ipqs": {},
            },
            "ipqs.private_key",
            id="missing_ipqs_private_key",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "ipqs": {"private_key": "test-private-key", "default_tlp": "TLP:ANBER"},
            },
            "ipqs.default_tlp",
            id="invalid_ipqs_default_tlp",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"max_tlp": "TLP:PURPLE"},
                "ipqs": {"private_key": "test-private-key"},
            },
            "connector.max_tlp",
            id="invalid_connector_max_tlp",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    # Given: Invalid input
    FakeConnectorSettings = _fake_settings(settings_dict)

    # When/Then: We create a ConnectorSettings instance with invalid input data
    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()
    assert str("Error validating configuration.") in str(err)
