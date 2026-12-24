import copy
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "fortinet": {"api_key": "test-api-key"},
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "fortinet, other",
        "log_level": "error",
        "duration_period": "PT12H",
    },
    "fortinet": {
        "api_key": "test-api-key",
        "url": "https://example.com/feed",
        "ioc_score": 80,
        "marking": "TLP:RED",
    },
}


def make_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build settings from a dict, without reading env vars or config files."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(copy.deepcopy(settings_dict))

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = make_settings(settings_dict)

    assert settings.fortinet.api_key.get_secret_value() == "test-api-key"


def test_settings_should_apply_defaults():
    settings = make_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "FORTINET-TI"
    assert settings.connector.scope == ["Fortinet"]
    assert settings.connector.duration_period == timedelta(hours=24)
    assert settings.fortinet.url == (
        "https://premiumapi.fortinet.com/v1/cti/feed/stix2?cc=all"
    )
    assert settings.fortinet.ioc_score == 50
    assert settings.fortinet.marking == "TLP:AMBER+STRICT"


def test_settings_should_default_connector_id():
    settings = make_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "217c5fae-8839-4531-9903-59c68866ad6c"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "fortinet": {"api_key": "test-api-key"},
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
            {"opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"]},
            id="missing_fortinet_api_key",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "fortinet": {"api_key": "test-api-key", "ioc_score": 101},
            },
            id="ioc_score_above_100",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "fortinet": {"api_key": "test-api-key", "ioc_score": -1},
            },
            id="ioc_score_below_0",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        make_settings(settings_dict)

    assert "Error validating configuration" in str(err.value)


def test_settings_should_not_expose_raw_values_in_validation_error():
    settings_dict = {
        "opencti": {"token": "super-secret-token-value"},
        "fortinet": {"api_key": "super-secret-api-key-value"},
    }

    with pytest.raises(ConfigValidationError) as err:
        make_settings(settings_dict)

    assert "opencti.url" in str(err.value.__cause__)
    assert "super-secret" not in str(err.value.__cause__)


def test_settings_should_migrate_deprecated_interval():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "fortinet": {"api_key": "test-api-key", "interval": 6},
    }

    with pytest.warns(UserWarning, match="fortinet.interval"):
        settings = make_settings(settings_dict)

    assert settings.connector.duration_period == timedelta(hours=6)


def test_settings_should_prefer_duration_period_over_deprecated_interval():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "connector": {"duration_period": "PT12H"},
        "fortinet": {"api_key": "test-api-key", "interval": 6},
    }

    with pytest.warns(UserWarning, match="Using only 'connector.duration_period'"):
        settings = make_settings(settings_dict)

    assert settings.connector.duration_period == timedelta(hours=12)


def test_settings_should_migrate_deprecated_marking_definition():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "fortinet": {"api_key": "test-api-key", "marking_definition": "TLP:GREEN"},
    }

    with pytest.warns(UserWarning, match="fortinet.marking_definition"):
        settings = make_settings(settings_dict)

    assert settings.fortinet.marking == "TLP:GREEN"


def test_settings_should_prefer_marking_over_deprecated_marking_definition():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "fortinet": {
            "api_key": "test-api-key",
            "marking": "TLP:RED",
            "marking_definition": "TLP:GREEN",
        },
    }

    with pytest.warns(UserWarning, match="Using only 'fortinet.marking'"):
        settings = make_settings(settings_dict)

    assert settings.fortinet.marking == "TLP:RED"
