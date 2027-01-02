"""Configuration parsing and validation."""

from __future__ import annotations

import pytest
from conftest import IMPORT_USER_ID, make_settings, settings_dict
from connector import ConnectorSettings
from connector.mapping import normalize_workflow_name
from connectors_sdk import BaseConfigModel, ConfigValidationError


@pytest.mark.parametrize(
    "threatmon",
    [
        {"api_key": "k", "import_user_ids": "u"},
        {"api_key": "k", "import_user_ids": "u1,u2", "customer_name": "Sub Company"},
    ],
)
def test_settings_accept_valid_input(threatmon):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler):
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "t"},
                    "connector": {"live_stream_id": "live"},
                    "threatmon_writeback": threatmon,
                }
            )

    settings = FakeConnectorSettings()
    assert isinstance(settings.threatmon_writeback, BaseConfigModel)
    assert settings.connector.live_stream_id == "live"


def test_minimal_settings_and_defaults():
    settings = make_settings()
    assert settings.connector.id == "1bc79362-0a82-496b-a304-108a766e5673"
    assert settings.connector.name == "ThreatMon Writeback"
    assert settings.connector.scope == ["Incident", "Case-Incident"]
    assert settings.connector.live_stream_listen_delete is False
    assert settings.connector.live_stream_recover is False
    cfg = settings.threatmon_writeback
    assert str(cfg.api_url).startswith("https://external.threatmonit.io/")
    assert cfg.import_user_id_set == {IMPORT_USER_ID}
    assert cfg.status_map["CLOSED"] == "Resolved"
    assert cfg.status_map["FALSE_POSITIVE"] == "False Positive"
    assert settings.to_helper_config()["connector"]["type"] == "STREAM"


def test_import_user_ids_list_forms():
    assert make_settings(
        import_user_ids="a, b,,"
    ).threatmon_writeback.import_user_id_set == {
        "a",
        "b",
    }
    assert make_settings(
        import_user_ids=["a", "b"]
    ).threatmon_writeback.import_user_id_set == {
        "a",
        "b",
    }


@pytest.mark.parametrize("value", ["", "ChangeMe", " , "])
def test_import_user_ids_required(value):
    with pytest.raises(ConfigValidationError):
        make_settings(import_user_ids=value)


@pytest.mark.parametrize(
    "mapping",
    ["CLOSED:Closed", "CLOSED", ":Resolved", ",", "CLOSED:Waiting For Approval"],
)
def test_bad_status_mapping_stops_the_start(mapping):
    with pytest.raises(ConfigValidationError):
        make_settings(status_mapping=mapping)


def test_status_mapping_is_case_and_separator_tolerant():
    cfg = make_settings(
        status_mapping="in progress:in progress, To-Do:OPEN"
    ).threatmon_writeback
    assert cfg.status_map == {"IN_PROGRESS": "In Progress", "TO_DO": "Open"}


def test_normalize_workflow_name():
    assert normalize_workflow_name(" In  progress ") == "IN_PROGRESS"
    assert normalize_workflow_name("false-positive") == "FALSE_POSITIVE"
    assert normalize_workflow_name(None) == ""


def test_api_key_is_required():
    data = settings_dict()
    del data["threatmon_writeback"]["api_key"]

    class Stub(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler):
            return handler(data)

    with pytest.raises(ConfigValidationError):
        Stub()


def test_secret_is_not_in_the_repr():
    assert "test-external-key" not in repr(make_settings())


@pytest.mark.parametrize("key", ["", "  ", "ChangeMe"])
def test_placeholder_api_key_stops_the_start(key):
    with pytest.raises(ConfigValidationError):
        make_settings(api_key=key)


def test_key_and_customer_name_are_stripped():
    cfg = make_settings(
        api_key=" k \n", customer_name=" Sub Company "
    ).threatmon_writeback
    assert cfg.api_key.get_secret_value() == "k"
    assert cfg.customer_name == "Sub Company"


def test_alarm_code_needs_ascii_digits():
    from connector.mapping import alarm_code

    def ref(value):
        return {
            "external_references": [{"source_name": "ThreatMon", "external_id": value}]
        }

    assert alarm_code(ref(" 123 ")) == 123
    for bad in ["²", "①", "١٢", "12a", "", "9" * 30]:
        assert alarm_code(ref(bad)) is None, bad
