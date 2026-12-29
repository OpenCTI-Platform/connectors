"""Tests of the configuration."""

import pytest
from conftest import make_settings
from connector import ConnectorSettings
from connectors_sdk import BaseExternalImportConnectorSettings, ConfigValidationError


def test_settings_need_nothing_but_opencti():
    settings = make_settings()

    assert issubclass(ConnectorSettings, BaseExternalImportConnectorSettings)
    assert settings.tajapps_android_c2.api_key is None
    assert settings.tajapps_android_c2.indicator_classes == [
        "c2",
        "delivery",
        "payload",
    ]


@pytest.mark.parametrize("api_key", ["", "  ", None])
def test_an_empty_api_key_means_the_free_feed(api_key, make_processor):
    processor = make_processor(api_key=api_key)

    assert processor.free_feed_client and not processor.real_time_client


@pytest.mark.parametrize(
    "options",
    [
        {"api_key": "ChangeMe"},
        {"indicator_classes": "c2,domains"},
        {"indicator_classes": ""},
        {"target_countries": "India"},
        {"import_since": "yesterday"},
    ],
)
def test_a_wrong_setting_stops_the_connector_at_startup(options):
    with pytest.raises(ConfigValidationError):
        make_settings(**options)


def test_lists_are_read_from_text():
    options = make_settings(
        indicator_classes="C2, payload", target_countries="in,tr"
    ).tajapps_android_c2

    assert options.indicator_classes == ["c2", "payload"]
    assert options.target_countries == ["IN", "TR"]


@pytest.mark.parametrize("missing", ["url", "token"])
def test_the_platform_settings_are_required(missing):
    class IncompleteSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler):
            opencti = {"url": "http://localhost:8080", "token": "test"}
            del opencti[missing]
            return handler({"opencti": opencti, "connector": {"id": "connector-id"}})

    with pytest.raises(ConfigValidationError):
        IncompleteSettings()


def test_settings_are_read_from_the_environment(monkeypatch):
    for name, value in {
        "OPENCTI_URL": "http://localhost:8080",
        "OPENCTI_TOKEN": "test",
        "CONNECTOR_ID": "connector-id",
        "CONNECTOR_DURATION_PERIOD": "PT15M",
        "TAJAPPS_ANDROID_C2_API_KEY": "tcf_test",
        "TAJAPPS_ANDROID_C2_INDICATOR_CLASSES": "c2",
        "TAJAPPS_ANDROID_C2_TARGET_COUNTRIES": "",
        "TAJAPPS_ANDROID_C2_CREATE_OBSERVABLES": "false",
    }.items():
        monkeypatch.setenv(name, value)

    settings = ConnectorSettings()

    assert settings.connector.duration_period.total_seconds() == 900
    assert settings.connector.name == "TajApps Android C2 Feed"
    options = settings.tajapps_android_c2
    assert options.api_key.get_secret_value() == "tcf_test"
    assert "tcf_test" not in str(settings)
    assert options.indicator_classes == ["c2"]
    assert options.target_countries == []
    assert options.create_observables is False
