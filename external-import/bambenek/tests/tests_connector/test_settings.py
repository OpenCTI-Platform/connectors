from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from bambenek_connector.settings import ConnectorSettings
from connectors_sdk import ConfigValidationError

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "bambenek": {"username": "user", "password": "pass"},
}


def make_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "domain, indicator",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "bambenek": {
                    "username": "user",
                    "password": "pass",
                    "collections": "c2_dga, c2_ip",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = make_settings(settings_dict)

    assert settings.bambenek.username == "user"
    assert settings.bambenek.password.get_secret_value() == "pass"


def test_settings_should_apply_defaults():
    settings = make_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Bambenek"
    assert settings.connector.scope == ["ipv4-addr", "ipv6-addr", "domain", "indicator"]
    assert settings.connector.duration_period == timedelta(hours=1)
    assert settings.bambenek.collections == [
        "c2_dga",
        "c2_dga_high_conf",
        "c2_domain",
        "c2_domain_highconf",
        "c2_ip",
        "c2_ip_highconf",
    ]


def test_settings_should_default_connector_id():
    settings = make_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "7c9dbe5c-9183-4b41-a8eb-e14a464c6ff9"
    assert UUID(settings.connector.id).version == 4


def test_settings_should_split_collections_string():
    settings = make_settings(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "bambenek": {
                "username": "user",
                "password": "pass",
                "collections": "c2_dga, c2_ip",
            },
        }
    )

    assert settings.bambenek.collections == ["c2_dga", "c2_ip"]


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "bambenek": {"username": "user", "password": "pass"},
            },
            id="missing_opencti_token",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"id": 1}},
            id="invalid_connector_id",
        ),
        pytest.param(
            {
                "opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"],
                "bambenek": {"password": "pass"},
            },
            id="missing_bambenek_username",
        ),
        pytest.param(
            {
                "opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"],
                "bambenek": {"username": "user"},
            },
            id="missing_bambenek_password",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        make_settings(settings_dict)

    assert "Error validating configuration" in str(err.value)


@pytest.mark.parametrize(
    "bambenek_dict",
    [
        pytest.param({"username": "", "password": "pass"}, id="username"),
        pytest.param({"username": "user", "password": ""}, id="password"),
    ],
)
def test_settings_should_raise_when_credential_is_empty(bambenek_dict):
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        make_settings(
            {
                "opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"],
                "bambenek": bambenek_dict,
            }
        )
