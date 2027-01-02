from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import BaseConfigModel, ConfigValidationError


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
                    "duration_period": "PT5M",
                },
                "rst_report_hub": {
                    "base_url": "https://api.rstcloud.net/v1",
                    "api_key": "ChangeMe",
                    "connection_timeout": 30,
                    "read_timeout": 60,
                    "retry_delay": 30,
                    "retry_attempts": 5,
                    "import_start_date": "20250101",
                    "fetch_interval": 300,
                    "language": "eng",
                    "create_observables": False,
                    "create_related_to": True,
                    "create_custom_ttps": True,
                    "report_labels_disabled": "",
                    "set_detection_flag": False,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {},
                "rst_report_hub": {
                    "api_key": "ChangeMe",
                },
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) accepts valid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake but valid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    """

    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    settings = FakeConnectorSettings()
    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.rst_report_hub, BaseConfigModel) is True


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param({}, "settings", id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "rst_report_hub": {
                    "base_url": "https://api.rstcloud.net/v1",
                    "api_key": "ChangeMe",
                    "connection_timeout": 30,
                    "read_timeout": 60,
                    "retry_delay": 30,
                    "retry_attempts": 5,
                    "import_start_date": "20250101",
                    "fetch_interval": 300,
                    "language": "eng",
                    "create_observables": False,
                    "create_related_to": True,
                    "create_custom_ttps": True,
                    "report_labels_disabled": "",
                    "set_detection_flag": False,
                },
            },
            "opencti.token",
            id="missing_opencti_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": 123456,
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "rst_report_hub": {
                    "base_url": "https://api.rstcloud.net/v1",
                    "api_key": "ChangeMe",
                    "connection_timeout": 30,
                    "read_timeout": 60,
                    "retry_delay": 30,
                    "retry_attempts": 5,
                    "import_start_date": "20250101",
                    "fetch_interval": 300,
                    "language": "eng",
                    "create_observables": False,
                    "create_related_to": True,
                    "create_custom_ttps": True,
                    "report_labels_disabled": "",
                    "set_detection_flag": False,
                },
            },
            "connector.id",
            id="invalid_connector_id",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) raises on invalid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake and invalid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    """

    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()
    assert str("Error validating configuration") in str(err)


@pytest.mark.parametrize(
    "rst_config, expected",
    [
        pytest.param(
            {},
            True,
            id="no_file_trigger_import_default",
        ),
        pytest.param(
            {"no_file_trigger_import": True},
            True,
            id="no_file_trigger_import_enabled",
        ),
        pytest.param(
            {"no_file_trigger_import": False},
            False,
            id="no_file_trigger_import_disabled",
        ),
        pytest.param(
            {"no_file_trigger_import": "true"},
            True,
            id="no_file_trigger_import_string_true",
        ),
        pytest.param(
            {"no_file_trigger_import": "false"},
            False,
            id="no_file_trigger_import_string_false",
        ),
    ],
)
def test_settings_should_parse_no_file_trigger_import(rst_config, expected):
    """Test the default and explicit values of the PDF import-trigger setting."""
    settings_dict = {
        "opencti": {
            "url": "http://localhost:8080",
            "token": "test-token",
        },
        "connector": {},
        "rst_report_hub": {
            "api_key": "ChangeMe",
            **rst_config,
        },
    }

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    settings = FakeConnectorSettings()

    assert settings.rst_report_hub.no_file_trigger_import is expected


@pytest.mark.parametrize(
    "connector, rst_config, expected",
    [
        ({}, {}, 300),
        ({"duration_period": "PT1H"}, {}, 3600),
        ({}, {"fetch_interval": "600"}, 600),
        ({"duration_period": "PT1H"}, {"fetch_interval": 600}, 3600),
    ],
)
@pytest.mark.filterwarnings("ignore:Deprecated setting")
def test_fetch_interval_is_migrated(connector, rst_config, expected):
    """The old interval in seconds is used unless `duration_period` is set."""
    settings_dict = {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "connector": connector,
        "rst_report_hub": {"api_key": "ChangeMe", **rst_config},
    }

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    period = FakeConnectorSettings().connector.duration_period
    assert period.total_seconds() == expected


def load(**rst_config):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "t"},
                    "connector": {},
                    "rst_report_hub": {"api_key": "ChangeMe", **rst_config},
                }
            )

    return FakeConnectorSettings().rst_report_hub


@pytest.mark.parametrize(
    "value, expected",
    [
        ("20250101", "20250101"),
        (20250101, "20250101"),
        ("2025-01-01", "20250101"),
        ("", ""),
        (None, ""),
    ],
)
def test_import_start_date_is_normalised(value, expected):
    assert load(import_start_date=value).import_start_date == expected


@pytest.mark.parametrize(
    "rst_config",
    [
        {"import_start_date": "ChangeMe"},
        {"retry_attempts": 0},
        {"retry_delay": -1},
        {"read_timeout": 0},
        {"connection_timeout": 0},
    ],
)
def test_wrong_values_are_refused_at_startup(rst_config):
    with pytest.raises(ConfigValidationError):
        load(**rst_config)
