import copy
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from harfanglab_incidents_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {},
    "harfanglab_incidents": {
        "url": "https://harfanglab.example.com",
        "token": "test-harfanglab-token",
        "alert_statuses": "new,investigating",
        "alert_types": "yara,sigma,ioc",
    },
}


def _settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(copy.deepcopy(settings_dict))

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict, expected_duration",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT10M",
                },
                "harfanglab_incidents": {
                    "url": "https://harfanglab.example.com/",
                    "ssl_verify": False,
                    "token": "test-harfanglab-token",
                    "import_threats": True,
                    "alert_statuses": "new",
                    "alert_types": "yara",
                    "default_marking": "TLP:AMBER",
                    "default_score": 80,
                    "import_start_date": "2024-01-01",
                },
            },
            timedelta(minutes=10),
            id="full_valid_settings_dict",
        ),
        pytest.param(
            MINIMAL_VALID_SETTINGS_DICT,
            timedelta(minutes=5),
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict, expected_duration):
    settings = _settings(settings_dict)

    assert settings.harfanglab_incidents.url == "https://harfanglab.example.com"
    assert settings.connector.duration_period == expected_duration


def test_settings_should_apply_defaults():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Harfanglab Incidents Connector"
    assert settings.connector.scope == ["harfanglab"]
    assert settings.connector.duration_period == timedelta(minutes=5)
    assert settings.harfanglab_incidents.ssl_verify is True
    assert settings.harfanglab_incidents.import_threats is False
    assert settings.harfanglab_incidents.default_marking == "TLP:CLEAR"
    assert settings.harfanglab_incidents.default_score is None
    assert settings.harfanglab_incidents.import_start_date == "1970-01-01"


@pytest.mark.parametrize(
    "raw_score, expected",
    [
        pytest.param("", None, id="empty_string"),
        pytest.param(0, 0, id="min"),
        pytest.param(100, 100, id="max"),
        pytest.param("80", 80, id="numeric_string"),
    ],
)
def test_settings_should_parse_default_score(raw_score, expected):
    settings_dict = copy.deepcopy(MINIMAL_VALID_SETTINGS_DICT)
    settings_dict["harfanglab_incidents"]["default_score"] = raw_score

    assert _settings(settings_dict).harfanglab_incidents.default_score == expected


def test_settings_should_unwrap_token_secret():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert "test-harfanglab-token" not in repr(settings.harfanglab_incidents.token)
    assert (
        settings.harfanglab_incidents.token.get_secret_value()
        == "test-harfanglab-token"
    )


def test_settings_should_default_connector_id():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "50ae36bd-47f8-4802-b878-796c65c73de4"
    assert UUID(settings.connector.id).version == 4


def _without(section: str, field: str) -> dict[str, Any]:
    settings_dict = {k: dict(v) for k, v in MINIMAL_VALID_SETTINGS_DICT.items()}
    del settings_dict[section][field]
    return settings_dict


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(_without("opencti", "token"), id="missing_opencti_token"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"id": 123},
            },
            id="invalid_connector_id",
        ),
        pytest.param(_without("harfanglab_incidents", "url"), id="missing_url"),
        pytest.param(_without("harfanglab_incidents", "token"), id="missing_token"),
        pytest.param(
            _without("harfanglab_incidents", "alert_statuses"),
            id="missing_alert_statuses",
        ),
        pytest.param(
            _without("harfanglab_incidents", "alert_types"), id="missing_alert_types"
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _settings(settings_dict)

    assert "Error validating configuration" in str(err.value)


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"default_score": -1}, id="score_below_min"),
        pytest.param({"default_score": 101}, id="score_above_max"),
        pytest.param({"default_score": "abc"}, id="score_not_a_number"),
        pytest.param({"default_marking": "TLP:AMBER+STRICT"}, id="unknown_marking"),
    ],
)
def test_settings_should_reject_out_of_range_values(overrides):
    settings_dict = {k: dict(v) for k, v in MINIMAL_VALID_SETTINGS_DICT.items()}
    settings_dict["harfanglab_incidents"].update(overrides)

    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _settings(settings_dict)


def test_settings_should_not_leak_token_in_validation_error():
    secret = "super-secret-token-value"
    settings_dict = _without("harfanglab_incidents", "url")
    settings_dict["harfanglab_incidents"]["token"] = secret

    with pytest.raises(ConfigValidationError) as err:
        _settings(settings_dict)

    # pydantic truncates input values in errors, so check a prefix of the secret
    for text in (str(err.value), repr(err.value), str(err.value.__cause__)):
        assert secret[:12] not in text
