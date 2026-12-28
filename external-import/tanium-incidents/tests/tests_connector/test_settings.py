import copy
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from tanium_incidents_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "tanium_incidents": {
        "url": "https://tanium.example.com/api",
        "url_console": "https://tanium.example.com",
        "token": "test-tanium-token",
    },
}


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(copy.deepcopy(settings_dict))

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict, expected_duration, expected_ssl_verify, expected_import_alerts, expected_start_date",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "tanium_incidents": {
                    "url": "https://tanium.example.com/api",
                    "url_console": "https://tanium.example.com",
                    "token": "test-tanium-token",
                    "ssl_verify": False,
                    "import_alerts": False,
                    "import_start_date": "2024-01-01",
                },
            },
            timedelta(minutes=5),
            False,
            False,
            datetime(2024, 1, 1, tzinfo=timezone.utc),
            id="full_valid_settings_dict",
        ),
        pytest.param(
            MINIMAL_VALID_SETTINGS_DICT,
            timedelta(hours=12),
            True,
            True,
            None,
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(
    settings_dict,
    expected_duration,
    expected_ssl_verify,
    expected_import_alerts,
    expected_start_date,
):
    settings = build_settings(settings_dict)

    assert settings.connector.duration_period == expected_duration
    assert settings.tanium_incidents.ssl_verify is expected_ssl_verify
    assert settings.tanium_incidents.import_alerts is expected_import_alerts
    assert settings.tanium_incidents.import_start_date == expected_start_date

    assert settings.tanium_incidents.url == settings_dict["tanium_incidents"]["url"]
    assert (
        settings.tanium_incidents.token.get_secret_value()
        == settings_dict["tanium_incidents"]["token"]
    )


def test_settings_should_apply_defaults():
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Tanium Threat Response Incidents"
    assert settings.connector.scope == ["tanium"]
    assert settings.connector.duration_period == timedelta(hours=12)
    assert settings.tanium_incidents.ssl_verify is True
    assert settings.tanium_incidents.import_alerts is True
    assert settings.tanium_incidents.import_start_date is None


def test_settings_should_default_connector_id():
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "851beaef-534a-494a-b8d8-be3eaf11b94f"
    assert UUID(settings.connector.id).version == 4


def test_settings_should_parse_import_start_date():
    settings = build_settings(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "tanium_incidents": {
                **MINIMAL_VALID_SETTINGS_DICT["tanium_incidents"],
                "import_start_date": "2024-01-01",
            },
        }
    )

    assert settings.tanium_incidents.import_start_date == datetime(
        2024, 1, 1, tzinfo=timezone.utc
    )


@pytest.mark.parametrize("empty_value", ["", None])
def test_settings_should_treat_empty_import_start_date_as_unset(empty_value):
    settings = build_settings(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "tanium_incidents": {
                **MINIMAL_VALID_SETTINGS_DICT["tanium_incidents"],
                "import_start_date": empty_value,
            },
        }
    )

    assert settings.tanium_incidents.import_start_date is None


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "tanium_incidents": MINIMAL_VALID_SETTINGS_DICT["tanium_incidents"],
            },
            id="missing_opencti",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "tanium_incidents": MINIMAL_VALID_SETTINGS_DICT["tanium_incidents"],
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
                    "tanium_incidents": {
                        k: v
                        for k, v in MINIMAL_VALID_SETTINGS_DICT[
                            "tanium_incidents"
                        ].items()
                        if k != missing
                    },
                },
                id=f"missing_tanium_incidents_{missing}",
            )
            for missing in ("url", "url_console", "token")
        ],
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)

    assert "Error validating configuration" in str(err.value)
