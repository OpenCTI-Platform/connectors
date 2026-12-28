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
                    "scope": "Incident",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:AMBER",
                },
                "attributiontools": {
                    "model_training_cron_utc": "0 3 * * 1",
                    "n_training_query_threads": 2,
                    "default_relation_confidence": 75,
                    "automatic_relation_creation": True,
                    "relation_creation_probability_treshold": 0.8,
                    "creator_org_identity_id": "identity--b0963901-cb74-56b2-9add-92c6d1a10332",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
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
    assert isinstance(settings.attributiontools, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    # Given: Only the required fields
    FakeConnectorSettings = _fake_settings(
        {"opencti": {"url": "http://localhost:8080", "token": "test-token"}}
    )

    # When: We create a ConnectorSettings instance
    settings = FakeConnectorSettings()

    # Then: The defaults apply
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.id == "074fe435-52e5-45dd-b3eb-f840d9f2fb5d"
    assert settings.connector.name == "attribution-tools"
    assert settings.connector.scope == ["Incident"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.RED
    assert settings.attributiontools.model_training_cron_utc == "0 0 * * *"
    assert settings.attributiontools.n_training_query_threads == 4
    assert settings.attributiontools.default_relation_confidence == 50
    assert settings.attributiontools.automatic_relation_creation is False
    assert settings.attributiontools.relation_creation_probability_treshold == 0.95
    assert (
        settings.attributiontools.creator_org_identity_id
        == "identity--b0963901-cb74-56b2-9add-92c6d1a10332"
    )


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param({}, "settings", id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"model_training_cron_utc": "not a cron"},
            },
            "attributiontools.model_training_cron_utc",
            id="invalid_model_training_cron_utc",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"n_training_query_threads": 0},
            },
            "attributiontools.n_training_query_threads",
            id="invalid_n_training_query_threads",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"default_relation_confidence": 101},
            },
            "attributiontools.default_relation_confidence",
            id="invalid_default_relation_confidence",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"relation_creation_probability_treshold": 1.5},
            },
            "attributiontools.relation_creation_probability_treshold",
            id="invalid_relation_creation_probability_treshold",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"automatic_relation_creation": "maybe"},
            },
            "attributiontools.automatic_relation_creation",
            id="invalid_automatic_relation_creation",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"creator_org_identity_id": "not-an-identity"},
            },
            "attributiontools.creator_org_identity_id",
            id="invalid_creator_org_identity_id",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"creator_org_identity_id": "identity--"},
            },
            "attributiontools.creator_org_identity_id",
            id="empty_creator_org_identity_id_uuid",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "attributiontools": {"creator_org_identity_id": "identity--not-a-uuid"},
            },
            "attributiontools.creator_org_identity_id",
            id="malformed_creator_org_identity_id_uuid",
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
