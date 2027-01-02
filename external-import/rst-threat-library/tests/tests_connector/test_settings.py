from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import ConfigValidationError


def _settings(rst: dict[str, Any] | None = None, connector: dict | None = None):
    config = {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "connector": {"id": "connector-id", **(connector or {})},
        "rst_threat_library": {"apikey": "test-api-key", **(rst or {})},
    }

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(config)

    return FakeConnectorSettings()


def test_defaults():
    settings = _settings()

    rst = settings.rst_threat_library
    assert str(rst.baseurl) == "https://api.rstcloud.net/v1"
    assert rst.auth_header == "x-api-key"
    assert rst.object_types == ["intrusion-sets", "malware", "tools", "campaigns"]
    assert rst.page_size == 20
    assert rst.timeout == 120
    assert rst.retry == 3
    assert rst.ssl_verify is True
    assert rst.proxy is None
    assert settings.connector.name == "RST Threat Library"
    assert settings.connector.scope == ["intrusion-set", "malware", "tool", "campaign"]
    assert settings.connector.duration_period == timedelta(hours=1)
    assert settings.connector.tlp_level == "clear"


def test_whole_catalogue_is_imported_by_default():
    assert _settings().rst_threat_library.import_since is None


def test_merge_split_is_off_by_default():
    rst = _settings().rst_threat_library

    assert rst.merge_split is False
    assert rst.sync_labels == ["RST Threat Library"]
    assert rst.reconcile_exclude_labels == []
    assert rst.reconcile_allow_created_by == []


def test_import_since_accepts_a_duration():
    since = _settings({"import_since": "P30D"}).rst_threat_library.import_since

    expected = datetime.now(timezone.utc) - timedelta(days=30)
    assert abs(since - expected) < timedelta(minutes=1)


def test_empty_import_since_means_no_date():
    assert _settings({"import_since": ""}).rst_threat_library.import_since is None


def test_settings_of_the_first_versions_do_not_break_the_start():
    _settings({"order_by": "modified", "respect_user_edits": "true", "proxy": ""})


def test_import_since_accepts_absolute_date():
    since = _settings(
        {"import_since": "2024-01-01T00:00:00Z"}
    ).rst_threat_library.import_since

    assert since == datetime(2024, 1, 1, tzinfo=timezone.utc)


def test_import_since_accepts_none():
    assert _settings({"import_since": None}).rst_threat_library.import_since is None


def test_tlp_level_stays_in_connector_section():
    settings = _settings(connector={"tlp_level": "amber+strict"})

    assert settings.connector.tlp_level == "amber+strict"
    assert settings.to_helper_config()["connector"]["tlp_level"] == "amber+strict"


def test_rejects_unknown_tlp_level():
    with pytest.raises(ConfigValidationError):
        _settings(connector={"tlp_level": "purple"})


def test_object_types_from_comma_separated_string():
    settings = _settings({"object_types": "malware, tools"})

    assert settings.rst_threat_library.object_types == ["malware", "tools"]


def test_rejects_unknown_object_type():
    with pytest.raises(ConfigValidationError):
        _settings({"object_types": "malware,reports"})


@pytest.mark.parametrize("page_size", [0, -1, 1001])
def test_rejects_invalid_page_size(page_size):
    with pytest.raises(ConfigValidationError):
        _settings({"page_size": page_size})


@pytest.mark.parametrize("page_size", [1, 1000])
def test_accepts_page_size_bounds(page_size):
    assert _settings({"page_size": page_size}).rst_threat_library.page_size == page_size


@pytest.mark.parametrize("field, value", [("timeout", 0), ("retry", -1)])
def test_rejects_invalid_timeout_and_retry(field, value):
    with pytest.raises(ConfigValidationError):
        _settings({field: value})


def test_api_key_is_required():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "t"},
                    "connector": {"id": "connector-id"},
                    "rst_threat_library": {},
                }
            )

    with pytest.raises(ConfigValidationError):
        FakeConnectorSettings()


def test_api_key_is_masked():
    settings = _settings()

    assert "test-api-key" not in repr(settings.rst_threat_library)
    assert settings.rst_threat_library.apikey.get_secret_value() == "test-api-key"


def test_invalid_opencti_url():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "not a url", "token": "t"},
                    "connector": {"id": "connector-id"},
                    "rst_threat_library": {"apikey": "k"},
                }
            )

    with pytest.raises(ConfigValidationError):
        FakeConnectorSettings()
