from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from connectors_sdk import BaseExternalImportConnectorSettings, ConfigValidationError
from flashpoint_connector.indicator_filter import IndicatorType
from flashpoint_connector.settings import ConnectorSettings


def fake_settings_dict() -> dict[str, dict[str, Any]]:
    """Create a fake and valid settings dict."""
    return {
        "opencti": {
            "url": "http://test-opencti-url/",
            "token": "test-opencti-token",
        },
        "connector": {
            "id": "test-connector-id",
            "name": "External Import Connector",
            "scope": "test",
            "log_level": "info",
            "duration_period": "PT2H",
        },
        "flashpoint": {
            "api_key": "test-flashpoint-api-key",
            "import_start_date": "2025-01-01T00:00:00Z",
            "import_reports": False,
            "guess_relationships_from_reports": True,
            "import_alerts": False,
            "alert_create_related_entities": True,
            "import_indicators": False,
            "import_extracted_config_domains_urls": True,
            "import_indicator_attack_patterns": False,
            "import_communities": True,
            "communities_queries": "cybersecurity, cyberattack",
            "import_ccm_alerts": True,
            "fresh_ccm_alerts_only": False,
            "indicator_tlp": "TLP:CLEAR",
            "indicator_exclude_types": "IPv4, file",
            "indicator_import_related_iocs": False,
            "indicator_min_verdict": "Suspicious",
            "indicator_keep_no_verdict": True,
            "indicator_max_age": "P90D",
            "indicator_require_attribution": True,
        },
    }


def build_settings(settings_dict: dict[str, dict[str, Any]]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict instead of the env/config vars."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_settings_should_be_external_import_connector_settings():
    assert issubclass(ConnectorSettings, BaseExternalImportConnectorSettings)


def test_settings_should_accept_valid_input():
    settings = build_settings(fake_settings_dict())

    assert settings.connector.id == "test-connector-id"
    assert settings.connector.scope == ["test"]
    assert settings.connector.duration_period == timedelta(hours=2)
    assert settings.flashpoint.api_key.get_secret_value() == "test-flashpoint-api-key"
    assert settings.flashpoint.import_start_date == datetime(
        2025, 1, 1, tzinfo=timezone.utc
    )
    assert settings.flashpoint.import_reports is False
    assert settings.flashpoint.guess_relationships_from_reports is True
    assert settings.flashpoint.import_alerts is False
    assert settings.flashpoint.alert_create_related_entities is True
    assert settings.flashpoint.import_indicators is False
    assert settings.flashpoint.import_extracted_config_domains_urls is True
    assert settings.flashpoint.import_indicator_attack_patterns is False
    assert settings.flashpoint.import_communities is True
    assert settings.flashpoint.communities_queries == ["cybersecurity", "cyberattack"]
    assert settings.flashpoint.import_ccm_alerts is True
    assert settings.flashpoint.fresh_ccm_alerts_only is False
    assert settings.flashpoint.indicator_tlp == "TLP:CLEAR"
    assert settings.flashpoint.indicator_exclude_types == [
        IndicatorType.IPV4,
        IndicatorType.FILE,
    ]
    assert settings.flashpoint.indicator_import_related_iocs is False
    assert settings.flashpoint.indicator_min_verdict == "suspicious"
    assert settings.flashpoint.indicator_keep_no_verdict is True
    assert settings.flashpoint.indicator_max_age == timedelta(days=90)
    assert settings.flashpoint.indicator_require_attribution is True


def test_settings_should_apply_defaults():
    settings = build_settings(
        {
            "opencti": {"url": "http://test-opencti-url/", "token": "test-token"},
            "flashpoint": {"api_key": "test-flashpoint-api-key"},
        }
    )

    assert settings.connector.id == "flashpoint--31419f2c-4239-4584-92fb-016b963ef01c"
    assert settings.connector.name == "Flashpoint"
    assert settings.connector.scope == ["flashpoint"]
    assert settings.connector.log_level == "error"
    assert settings.connector.duration_period == timedelta(hours=1)
    assert settings.flashpoint.import_start_date < datetime.now(tz=timezone.utc)
    assert settings.flashpoint.import_reports is True
    assert settings.flashpoint.guess_relationships_from_reports is False
    assert settings.flashpoint.import_indicators is True
    assert settings.flashpoint.import_extracted_config_domains_urls is False
    assert settings.flashpoint.import_indicator_attack_patterns is True
    assert settings.flashpoint.import_alerts is True
    assert settings.flashpoint.alert_create_related_entities is False
    assert settings.flashpoint.import_communities is False
    assert settings.flashpoint.communities_queries == ["cybersecurity", "cyberattack"]
    assert settings.flashpoint.import_ccm_alerts is False
    assert settings.flashpoint.fresh_ccm_alerts_only is True
    assert settings.flashpoint.indicator_tlp == "TLP:GREEN"
    assert settings.flashpoint.indicator_exclude_types == []
    assert settings.flashpoint.indicator_import_related_iocs is True
    assert settings.flashpoint.indicator_min_verdict is None
    assert settings.flashpoint.indicator_keep_no_verdict is False
    assert settings.flashpoint.indicator_max_age is None
    assert settings.flashpoint.indicator_require_attribution is False


@pytest.mark.parametrize(
    "section, field, value",
    [
        pytest.param("flashpoint", "api_key", None, id="missing_api_key"),
        pytest.param("flashpoint", "indicator_tlp", "TLP:WHITE", id="invalid_tlp"),
        pytest.param("opencti", "url", "not-a-url", id="invalid_opencti_url"),
        pytest.param(
            "flashpoint", "indicator_exclude_types", "ipv4,ip", id="unknown_type"
        ),
        pytest.param(
            "flashpoint", "indicator_exclude_types", "md5", id="alias_not_accepted"
        ),
        pytest.param(
            "flashpoint", "indicator_min_verdict", "high", id="unknown_verdict"
        ),
        pytest.param("flashpoint", "indicator_max_age", "90", id="not_a_duration"),
        pytest.param("flashpoint", "indicator_max_age", "PT0S", id="zero_duration"),
    ],
)
def test_settings_should_raise_on_invalid_input(section, field, value):
    settings_dict = fake_settings_dict()
    if value is None:
        del settings_dict[section][field]
    else:
        settings_dict[section][field] = value

    with pytest.raises(ConfigValidationError):
        build_settings(settings_dict)


def test_settings_should_migrate_deprecated_interval():
    settings_dict = fake_settings_dict()
    del settings_dict["connector"]["duration_period"]
    settings_dict["flashpoint"]["interval"] = "120"  # minutes

    with pytest.warns(UserWarning, match="flashpoint.interval"):
        settings = build_settings(settings_dict)

    assert settings.connector.duration_period == timedelta(minutes=120)


def test_settings_should_raise_on_null_deprecated_interval():
    settings_dict = fake_settings_dict()
    del settings_dict["connector"]["duration_period"]
    settings_dict["flashpoint"]["interval"] = None

    with pytest.warns(UserWarning, match="flashpoint.interval"):
        with pytest.raises(ConfigValidationError):
            build_settings(settings_dict)


def test_settings_should_load_environment_variables(monkeypatch):
    monkeypatch.setenv("OPENCTI_URL", "http://test-opencti-url/")
    monkeypatch.setenv("OPENCTI_TOKEN", "test-opencti-token")
    monkeypatch.setenv("CONNECTOR_DURATION_PERIOD", "PT30M")
    monkeypatch.setenv("FLASHPOINT_API_KEY", "test-flashpoint-api-key")
    monkeypatch.setenv("FLASHPOINT_COMMUNITIES_QUERIES", "a,b")

    settings = ConnectorSettings()

    assert settings.connector.duration_period == timedelta(minutes=30)
    assert settings.flashpoint.api_key.get_secret_value() == "test-flashpoint-api-key"
    assert settings.flashpoint.communities_queries == ["a", "b"]


def test_to_helper_config_should_serialize_for_pycti():
    helper_config = build_settings(fake_settings_dict()).to_helper_config()

    assert helper_config["opencti"]["token"] == "test-opencti-token"
    assert helper_config["connector"]["type"] == "EXTERNAL_IMPORT"
    assert helper_config["connector"]["scope"] == "test"


def test_settings_should_read_an_empty_min_verdict_as_not_set():
    settings_dict = fake_settings_dict()
    settings_dict["flashpoint"]["indicator_min_verdict"] = ""

    settings = build_settings(settings_dict)

    assert settings.flashpoint.indicator_min_verdict is None


def test_settings_should_read_an_empty_max_age_as_not_set():
    settings_dict = fake_settings_dict()
    settings_dict["flashpoint"]["indicator_max_age"] = ""

    settings = build_settings(settings_dict)

    assert settings.flashpoint.indicator_max_age is None
