from datetime import timedelta
from typing import Any

import pytest
from conftest import settings_dict
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorSettings,
    ConfigValidationError,
)


def build(data: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(data)

    return FakeConnectorSettings()


def test_settings_should_be_external_import_connector_settings():
    assert issubclass(ConnectorSettings, BaseExternalImportConnectorSettings) is True


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(settings_dict(), id="full_valid_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "threatmon": {"ioc_api_key": "test-ioc-key"},
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(data):
    settings = build(data)
    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.threatmon, BaseConfigModel) is True


def test_settings_defaults():
    config = build(settings_dict()).threatmon
    assert str(config.taxii_url) == "https://ioc.threatmonit.io/taxii/"
    assert config.collections == []
    assert config.lookback == timedelta(hours=3)
    assert config.max_pages_per_run == 200
    assert config.min_score == 0
    assert config.create_observables is True
    assert config.create_locations is True
    assert config.tlp_level is None
    # The secret is never shown in clear.
    assert "test-ioc-key" not in repr(config)


@pytest.mark.parametrize(
    "data, field_name",
    [
        pytest.param(
            {
                **settings_dict(),
                "opencti": {"url": "http://localhost:PORT", "token": "t"},
            },
            "opencti.url",
            id="invalid_opencti_url",
        ),
        pytest.param(
            {**settings_dict(), "threatmon": {}},
            "THREATMON_IOC_API_KEY",
            id="missing_ioc_api_key",
        ),
        pytest.param(
            settings_dict(alarm_url="https://dashboard.example/alarms"),
            "alarm_code",
            id="alarm_url_without_placeholder",
        ),
        pytest.param(
            settings_dict(alarms_as="ticket"),
            "alarms_as",
            id="invalid_alarms_as",
        ),
        pytest.param(
            settings_dict(alarms_min_severity="urgent"),
            "alarms_min_severity",
            id="invalid_alarms_min_severity",
        ),
        pytest.param(
            settings_dict(min_score=101),
            "min_score",
            id="min_score_above_100",
        ),
        pytest.param(
            settings_dict(max_pages_per_run=0),
            "max_pages_per_run",
            id="max_pages_per_run_zero",
        ),
        pytest.param(
            settings_dict(tlp_level="purple"),
            "tlp_level",
            id="invalid_tlp_level",
        ),
        pytest.param(
            settings_dict(lookback="three hours"),
            "lookback",
            id="invalid_lookback_duration",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(data, field_name):
    with pytest.raises(ConfigValidationError) as err:
        build(data)
    assert "Error validating configuration" in str(err.value)
    assert field_name in str(err.value.__cause__)


def test_each_feed_is_enabled_by_its_key():
    ioc_only = build(settings_dict()).threatmon
    assert ioc_only.import_indicators and not ioc_only.import_alarms
    alarms_only = build(
        settings_dict(ioc_api_key=None, external_api_key="ext")
    ).threatmon
    assert alarms_only.import_alarms and not alarms_only.import_indicators
    assert alarms_only.alarms_as == "incident"
    assert alarms_only.alarms_tlp_level.value == "amber+strict"
    assert alarms_only.alarms_lookback == timedelta(minutes=30)
