import copy
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import (
    BaseConfigModel,
    ConfigValidationError,
)
from settings import ConnectorSettings

REQUIRED_GOOGLE_DRIVE_SETTINGS = {
    "private_key": "test-private-key",
    "client_email": "test@test-project.iam.gserviceaccount.com",
    "folder_name": "Reports",
    "report_author": "Test Author",
}

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "google_drive": REQUIRED_GOOGLE_DRIVE_SETTINGS,
}


def _settings_from(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(copy.deepcopy(settings_dict))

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
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT10M",
                },
                "google_drive": {
                    **REQUIRED_GOOGLE_DRIVE_SETTINGS,
                    "project_id": "test-project",
                    "private_key_id": "test-private-key-id",
                    "client_id": "123456789",
                    "client_x509_cert_url": "https://example.com/x509",
                    "types": "application/pdf",
                    "report_type": "internal-report",
                    "report_marking": "TLP:GREEN",
                    "report_labels": "a, b",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _settings_from(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.google_drive, BaseConfigModel) is True


def test_settings_should_apply_defaults():
    settings = _settings_from(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Google Drive"
    assert settings.connector.scope == ["google-drive"]
    assert settings.connector.duration_period.total_seconds() == 300
    assert settings.connector.run_and_terminate is False
    assert settings.google_drive.types == [
        "application/pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ]
    assert settings.google_drive.report_type == "threat-report"
    assert settings.google_drive.report_marking == "TLP:AMBER"
    assert settings.google_drive.report_labels == []
    assert settings.google_drive.project_id is None
    assert settings.google_drive.private_key_id is None
    assert settings.google_drive.client_id is None
    assert settings.google_drive.client_x509_cert_url is None


def test_settings_should_split_and_strip_lists():
    settings = _settings_from(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "google_drive": {
                **REQUIRED_GOOGLE_DRIVE_SETTINGS,
                "types": "application/pdf, text/plain",
                "report_labels": "one, two",
            },
        }
    )

    assert settings.google_drive.types == ["application/pdf", "text/plain"]
    assert settings.google_drive.report_labels == ["one", "two"]


def test_settings_should_default_connector_id():
    settings = _settings_from(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "e865dd25-fd05-4aa2-a446-62224a383056"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "google_drive": REQUIRED_GOOGLE_DRIVE_SETTINGS,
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
        *[
            pytest.param(
                {
                    **MINIMAL_VALID_SETTINGS_DICT,
                    "google_drive": {**REQUIRED_GOOGLE_DRIVE_SETTINGS, empty: ""},
                },
                id=f"empty_{empty}",
            )
            for empty in ("folder_name", "report_author")
        ],
        *[
            pytest.param(
                {
                    **MINIMAL_VALID_SETTINGS_DICT,
                    "google_drive": {
                        k: v
                        for k, v in REQUIRED_GOOGLE_DRIVE_SETTINGS.items()
                        if k != missing
                    },
                },
                id=f"missing_{missing}",
            )
            for missing in REQUIRED_GOOGLE_DRIVE_SETTINGS
        ],
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _settings_from(settings_dict)

    assert str(err.value) == "Error validating configuration."


def test_settings_should_migrate_deprecated_interval():
    with pytest.warns(UserWarning, match="google_drive.interval"):
        settings = _settings_from(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "google_drive": {**REQUIRED_GOOGLE_DRIVE_SETTINGS, "interval": 10},
            }
        )

    assert settings.connector.duration_period.total_seconds() == 600


def test_settings_should_prefer_duration_period_over_deprecated_interval():
    with pytest.warns(UserWarning, match="Using only 'connector.duration_period'"):
        settings = _settings_from(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"duration_period": "PT30M"},
                "google_drive": {**REQUIRED_GOOGLE_DRIVE_SETTINGS, "interval": 10},
            }
        )

    assert settings.connector.duration_period.total_seconds() == 1800


@pytest.mark.parametrize("log_level", ["INFO", "Error", "debug", "WARNING"])
def test_settings_should_accept_log_level_in_any_case(log_level):
    settings = _settings_from(
        {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"log_level": log_level}}
    )

    assert settings.connector.log_level == log_level.lower()


def test_settings_should_reject_unknown_log_level():
    with pytest.raises(ConfigValidationError):
        _settings_from(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"log_level": "LOUD"}}
        )


@pytest.mark.parametrize("duration", ["PT0S", "PT0.5S", "-PT5M"])
def test_settings_should_reject_duration_period_below_one_second(duration):
    with pytest.raises(ConfigValidationError):
        _settings_from(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"duration_period": duration}}
        )


def test_settings_should_reach_helper_config_with_run_and_terminate():
    settings = _settings_from(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "connector": {"run_and_terminate": True},
        }
    )

    assert settings.connector.run_and_terminate is True
    assert settings.to_helper_config()["connector"]["run_and_terminate"] is True


def test_settings_should_accept_one_second_duration_period():
    settings = _settings_from(
        {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"duration_period": "PT1S"}}
    )

    assert settings.connector.duration_period.total_seconds() == 1


@pytest.mark.parametrize("empty", ["private_key", "client_email"])
def test_settings_should_reject_empty_service_account_secrets(empty):
    with pytest.raises(ConfigValidationError):
        _settings_from(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "google_drive": {**REQUIRED_GOOGLE_DRIVE_SETTINGS, empty: ""},
            }
        )


def test_settings_should_coerce_numeric_client_id_to_string():
    settings = _settings_from(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "google_drive": {
                **REQUIRED_GOOGLE_DRIVE_SETTINGS,
                "client_id": 123456789012345678901,
            },
        }
    )

    assert settings.google_drive.client_id == "123456789012345678901"


@pytest.mark.parametrize(
    "marking, expected",
    [("TLP:RED", "TLP:RED"), ("tlp:clear", "TLP:CLEAR"), ("Tlp:Amber", "TLP:AMBER")],
)
def test_settings_should_accept_report_marking_in_any_case(marking, expected):
    settings = _settings_from(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "google_drive": {
                **REQUIRED_GOOGLE_DRIVE_SETTINGS,
                "report_marking": marking,
            },
        }
    )

    assert settings.google_drive.report_marking == expected


def test_settings_should_reject_unknown_report_marking():
    with pytest.raises(ConfigValidationError):
        _settings_from(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "google_drive": {
                    **REQUIRED_GOOGLE_DRIVE_SETTINGS,
                    "report_marking": "TLP:AMBRE",
                },
            }
        )
