import json
from datetime import timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from connector.config_loader import GreynoiseConfig
from connector.connector import (
    FEED_FORMAT,
    FEED_PROFILE,
    FILE_TIMEOUT,
    INTEGRATION_NAME,
    GreyNoiseFeedConnector,
)
from greynoise.exceptions import RateLimitError, RequestFailure
from pydantic import SecretStr, ValidationError

IDENTITY_ID = "identity--11111111-1111-4111-8111-111111111111"
MALICIOUS_QUERY = "last_seen_malicious:24h classification:malicious"
FEED_CSV = """ip,classification,first_seen,last_seen,actor,bsi.trust_level,bsi.name
147.185.132.49,benign,2025-10-14 00:00:00,2026-11-19 19:35:28,Cortex Xpanse,,
162.216.149.24,benign,2025-10-14 00:00:00,2026-11-19 19:35:24,Cortex Xpanse,3,Google Cloud
45.3.41.182,malicious,2026-05-21 00:00:00,2026-11-19 19:35:26,,,
1.2.3.4,malicious,2026-05-21 00:00:00,2026-11-19 18:00:00,,,
not-an-ip,malicious,2026-05-21 00:00:00,2026-11-19 19:35:10,,,
8.8.8.8,malicious,2026-05-21 00:00:00,,,,
167.94.145.21,benign,2025-10-14 00:00:00,2026-11-19 19:35:23,Censys,1,Censys
91.231.89.180,benign,2025-12-12 00:00:00,2026-11-19 19:35:18,ONYPHE,2,ONYPHE
"""


def file_result(**overrides):
    values = {
        "status": "ok",
        "generated_at": "2026-11-19T19:35:28Z",
        "file_profile": FEED_PROFILE,
        "row_count": 8,
        "total_count": 8,
        "truncated": False,
        "feed_status": "enabled",
        "retry_after": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture
def config():
    cfg = MagicMock()
    cfg.greynoise_feed.api_key = SecretStr("test-key")
    cfg.greynoise_feed.feed_type = "malicious"
    cfg.greynoise_feed.feed_scope = "greynoise"
    cfg.greynoise_feed.callback_enabled = False
    cfg.greynoise_feed.callback_days = 7
    cfg.greynoise_feed.limit = 10000
    cfg.greynoise_feed.indicator_score_malicious = 75
    cfg.greynoise_feed.indicator_score_suspicious = 50
    cfg.greynoise_feed.indicator_score_benign = 20
    cfg.connector.duration_period = timedelta(hours=6)
    return cfg


@pytest.fixture
def helper():
    connector_helper = MagicMock()
    connector_helper.connect_id = "connector-id"
    connector_helper.api.identity.create.return_value = {"standard_id": IDENTITY_ID}
    connector_helper.api.label.read_or_create_unchecked.side_effect = (
        lambda value, color: {"value": value}
    )
    connector_helper.api.work.initiate_work.return_value = "work-1"
    connector_helper.get_state.return_value = {
        "last_run_timestamp": "2026-11-19T00:00:00+00:00",
        "most_recent_last_seen": "2026-11-19T19:00:00+00:00",
        "api_key_error": False,
    }
    connector_helper.stix2_create_bundle.side_effect = lambda objects: objects
    return connector_helper


@pytest.fixture
def connector(config, helper):
    return GreyNoiseFeedConnector(config, helper)


def indicators_from(helper):
    sent = []
    for call in helper.stix2_create_bundle.call_args_list:
        sent.extend(call.args[0])
    return [obj for obj in sent if obj["type"] == "indicator"]


def test_get_feed_query_builds_known_queries(connector):
    assert connector.get_feed_query("malicious") == MALICIOUS_QUERY
    assert connector.get_feed_query("all") == "last_seen:24h"
    assert "classification:suspicious" in connector.get_feed_query(
        "malicious+suspicious"
    )


def test_get_feed_query_adds_workspace_labels_for_non_default_scopes(connector):
    assert connector.get_feed_query("all", "greynoise+community") == (
        "(last_seen:24h AND (workspace_label:greynoise OR workspace_label:community))"
    )
    assert connector.get_feed_query("malicious", "community") == (
        "(last_seen_malicious:24h classification:malicious AND "
        "(workspace_label:community))"
    )
    assert connector.get_feed_query("benign+malicious", "personal+community") == (
        "(((last_seen_malicious:24h classification:malicious) OR "
        "(last_seen_benign:24h classification:benign)) AND "
        "(workspace_label:community OR workspace_label:personal))"
    )


def test_get_feed_query_rejects_unknown_scope(connector):
    with pytest.raises(SystemExit):
        connector.get_feed_query("all", "riot")


def test_feed_scope_defaults_to_greynoise_and_accepts_any_order():
    assert GreynoiseConfig(api_key="key").feed_scope == "greynoise"
    assert (
        GreynoiseConfig(api_key="key", feed_scope="personal+greynoise").feed_scope
        == "greynoise+personal"
    )


def test_callback_feed_is_disabled_by_default_and_keeps_a_seven_day_window():
    config = GreynoiseConfig(api_key="key")

    assert config.callback_enabled is False
    assert config.callback_days == 7


def test_callback_days_must_stay_within_the_api_window():
    with pytest.raises(ValidationError):
        GreynoiseConfig(api_key="key", callback_days=8)


def test_feed_scope_rejects_an_unknown_dataset():
    with pytest.raises(ValidationError):
        GreynoiseConfig(api_key="key", feed_scope="riot")


def test_get_feed_query_rejects_unknown_type(connector):
    with pytest.raises(SystemExit):
        connector.get_feed_query("nope")


def test_process_imports_opencti_profile_csv(connector, helper):
    session = MagicMock()
    session.gnql_file_metadata.return_value = file_result(
        truncated=True, total_count=20
    )

    def write_feed(query, output, **kwargs):
        with open(output, "w", encoding="utf-8") as handle:
            handle.write(FEED_CSV)
        return file_result()

    session.gnql_file.side_effect = write_feed

    with patch("connector.connector.GreyNoise", return_value=session) as client_cls:
        connector.process()

    client_cls.assert_called_once()
    api_config = client_cls.call_args.args[0]
    assert api_config.api_key == "test-key"
    assert api_config.integration_name == INTEGRATION_NAME
    file_args = {
        "limit": 10000,
        "format": FEED_FORMAT,
        "profile": FEED_PROFILE,
        "integration": INTEGRATION_NAME,
        "timeout": FILE_TIMEOUT,
    }
    session.gnql_file_metadata.assert_called_once_with(MALICIOUS_QUERY, **file_args)
    session.gnql_file.assert_called_once()
    assert session.gnql_file.call_args.args[0] == MALICIOUS_QUERY
    assert session.gnql_file.call_args.kwargs == file_args
    session.close.assert_called_once()

    imported = {indicator["name"]: indicator for indicator in indicators_from(helper)}
    assert set(imported) == {
        "147.185.132.49",
        "162.216.149.24",
        "45.3.41.182",
        "167.94.145.21",
        "91.231.89.180",
    }

    cloud = imported["162.216.149.24"]
    assert cloud["labels"] == [
        "gn-classification: benign",
        "gn-benign-actor: Cortex Xpanse",
        "gn-trust-level: context only",
        "gn-provider: Google Cloud",
    ]
    assert cloud["x_opencti_score"] == 20
    assert imported["45.3.41.182"]["x_opencti_score"] == 75
    assert imported["45.3.41.182"]["labels"] == ["gn-classification: malicious"]
    assert imported["167.94.145.21"]["labels"] == [
        "gn-classification: benign",
        "gn-benign-actor: Censys",
        "gn-trust-level: reasonably ignore",
        "gn-provider: Censys",
    ]
    assert imported["91.231.89.180"]["labels"] == [
        "gn-classification: benign",
        "gn-benign-actor: ONYPHE",
        "gn-trust-level: commonly seen",
        "gn-provider: ONYPHE",
    ]
    created = json.loads(imported["147.185.132.49"].serialize())["created"]
    assert created == "2025-10-14T00:00:00.000Z"

    relationships = [
        obj
        for call in helper.stix2_create_bundle.call_args_list
        for obj in call.args[0]
        if obj["type"] == "relationship"
    ]
    assert relationships
    assert {item["relationship_type"] for item in relationships} == {"based-on"}

    state = helper.set_state.call_args.args[0]
    assert state["api_key_error"] is False
    assert state["most_recent_last_seen"] == "2026-11-19T19:35:28+00:00"
    helper.api.work.to_processed.assert_called_once()
    warning_messages = [
        call.args[0] for call in helper.connector_logger.warning.call_args_list
    ]
    assert (
        "GreyNoise feed file was truncated at the configured limit" in warning_messages
    )
    assert (
        "GreyNoise feed row is not an IPv4 address and will be skipped"
        in warning_messages
    )


def test_process_sends_a_bundle_per_batch(connector, helper, monkeypatch):
    monkeypatch.setattr("connector.connector.BUNDLE_BATCH_SIZE", 3)
    session = MagicMock()
    session.gnql_file_metadata.return_value = file_result(row_count=2, total_count=2)

    def write_feed(query, output, **kwargs):
        with open(output, "w", encoding="utf-8") as handle:
            handle.write(
                "ip,classification,first_seen,last_seen,actor,bsi.trust_level,bsi.name\n"
                "147.185.132.49,benign,2025-10-14 00:00:00,2026-11-19 19:35:28,Cortex Xpanse,,\n"
                "45.3.41.182,malicious,2026-05-21 00:00:00,2026-11-19 19:35:26,,,\n"
            )
        return file_result(row_count=2, total_count=2)

    session.gnql_file.side_effect = write_feed
    with patch("connector.connector.GreyNoise", return_value=session):
        connector.process()

    assert helper.send_stix2_bundle.call_count == 2
    for call in helper.stix2_create_bundle.call_args_list:
        assert len(call.args[0]) == 3


def test_process_does_not_advance_state_while_file_is_provisioning(connector, helper):
    session = MagicMock()
    session.gnql_file_metadata.return_value = file_result(
        status="provisioning", retry_after=0, row_count=None, total_count=None
    )
    with (
        patch("connector.connector.GreyNoise", return_value=session),
        patch("connector.connector.time.sleep"),
    ):
        connector.process()

    assert session.gnql_file_metadata.call_count == 5
    session.gnql_file.assert_not_called()
    helper.set_state.assert_not_called()
    helper.api.work.initiate_work.assert_not_called()


def test_process_records_api_key_error(connector, helper):
    session = MagicMock()
    session.gnql_file_metadata.side_effect = RequestFailure(
        401, {"message": "unauthorized"}
    )
    with patch("connector.connector.GreyNoise", return_value=session):
        connector.process()

    state = helper.set_state.call_args.args[0]
    assert state["api_key_error"] is True
    assert state["most_recent_last_seen"] == "2026-11-19T19:00:00+00:00"
    session.gnql_file.assert_not_called()


def test_process_stops_when_api_key_error_is_stored(connector, helper):
    helper.get_state.return_value = {"api_key_error": True}
    with patch("connector.connector.GreyNoise") as client:
        connector.process()

    client.assert_not_called()
    helper.set_state.assert_not_called()


def test_process_keeps_state_when_rate_limited(connector, helper):
    session = MagicMock()
    session.gnql_file_metadata.side_effect = RateLimitError(
        429, {"message": "quota exceeded"}
    )
    with patch("connector.connector.GreyNoise", return_value=session):
        connector.process()

    helper.set_state.assert_not_called()
    session.gnql_file.assert_not_called()


def test_process_completes_when_feed_file_is_empty(connector, helper):
    session = MagicMock()
    session.gnql_file_metadata.return_value = file_result(row_count=0, total_count=0)
    with patch("connector.connector.GreyNoise", return_value=session):
        connector.process()

    session.gnql_file.assert_not_called()
    helper.api.work.initiate_work.assert_not_called()
    state = helper.set_state.call_args.args[0]
    assert state["api_key_error"] is False
    assert state["most_recent_last_seen"] == "2026-11-19T19:00:00+00:00"
    session.callback_file_metadata.assert_not_called()
    session.callback_file.assert_not_called()


CALLBACK_CHECKPOINT = "2026-10-26T00:00:00+00:00"
CALLBACK_CSV = (
    "ip,is_stage2,is_stage1,first_seen,last_seen,scanner_count,file_count"
    ",country_code,trust_level,bsi.name\r\n"
    "198.51.100.42,1,0,2026-10-20 08:00:00,2026-10-26 12:00:00,3,1,NL,,Google Cloud\r\n"
    "198.51.100.43,0,1,2026-10-21 08:00:00,2026-10-26 13:30:00,2,1,US,,\r\n"
    "198.51.100.44,0,0,2026-10-22 08:00:00,2026-10-26 14:15:00,1,0,DE,2,ONYPHE\r\n"
    "198.51.100.45,1,0,2026-10-22 08:00:00,2026-10-26 15:45:30,1,0,FR,,\r\n"
    "not-an-ip,1,0,2026-10-22 08:00:00,2026-10-26 12:00:00,1,0,FR,,\r\n"
)


def run_callback(
    connector,
    helper,
    csv_text=CALLBACK_CSV,
    scanner_csv=None,
    checkpoint=CALLBACK_CHECKPOINT,
):
    """Run process() with the callback feed enabled and return the download."""

    connector.config.greynoise_feed.callback_enabled = True
    helper.get_state.return_value = {
        **helper.get_state.return_value,
        "callback_most_recent_last_seen": checkpoint,
    }
    session = MagicMock()
    downloaded = {}

    if scanner_csv is None:
        session.gnql_file_metadata.return_value = file_result(
            row_count=0, total_count=0
        )
    else:
        session.gnql_file_metadata.return_value = file_result()

        def write_feed(query, output, **kwargs):
            with open(output, "w", encoding="utf-8", newline="") as handle:
                handle.write(scanner_csv)
            return file_result()

        session.gnql_file.side_effect = write_feed

    session.callback_file_metadata.return_value = file_result(
        row_count=4, file_profile="opencti-callback@3"
    )

    def write_callback(output, **kwargs):
        downloaded["path"] = output
        downloaded["kwargs"] = kwargs
        with open(output, "w", encoding="utf-8", newline="") as handle:
            handle.write(csv_text)
        return file_result(row_count=4, file_profile="opencti-callback@3")

    session.callback_file.side_effect = write_callback
    with patch("connector.connector.GreyNoise", return_value=session):
        connector.process()
    return session, downloaded


def sent_objects(helper, object_type):
    return {
        (obj["name"] if object_type == "indicator" else obj["value"]): obj
        for call in helper.stix2_create_bundle.call_args_list
        for obj in call.args[0]
        if obj["type"] == object_type
    }


def test_callback_import_scores_only_ips_without_an_indicator(connector, helper):
    helper.api.indicator.list.return_value = [
        {"id": "indicator--1", "pattern": "[ipv4-addr:value = '198.51.100.45']"}
    ]

    session, downloaded = run_callback(connector, helper)

    session.callback_file_metadata.assert_called_once_with(
        query="last_seen:7d",
        format="csv",
        profile="opencti-callback@3",
        integration=INTEGRATION_NAME,
        timeout=(30, 600),
    )
    assert downloaded["kwargs"]["query"] == "last_seen:7d"
    assert downloaded["kwargs"]["profile"] == "opencti-callback@3"
    assert downloaded["kwargs"]["integration"] == INTEGRATION_NAME
    assert not Path(downloaded["path"]).exists()

    lookup = helper.api.indicator.list.call_args.kwargs
    assert lookup["filters"]["filters"][0]["key"] == "pattern"
    assert lookup["filters"]["filters"][0]["values"] == [
        "[ipv4-addr:value = '198.51.100." + str(last) + "']" for last in range(42, 46)
    ]

    indicators = sent_objects(helper, "indicator")
    assert set(indicators) == {
        "198.51.100.42",
        "198.51.100.43",
        "198.51.100.44",
        "198.51.100.45",
    }
    assert indicators["198.51.100.42"]["x_opencti_score"] == 75
    assert indicators["198.51.100.42"]["labels"] == ["gn-callback-stage: stage 2"]
    assert "Stage 2" in indicators["198.51.100.42"]["description"]
    assert indicators["198.51.100.43"]["x_opencti_score"] == 50
    assert indicators["198.51.100.43"]["labels"] == ["gn-callback-stage: stage 1"]
    assert indicators["198.51.100.44"]["x_opencti_score"] == 50
    assert indicators["198.51.100.44"]["labels"] == [
        "gn-callback-stage: unconfirmed",
        "gn-trust-level: commonly seen",
        "gn-provider: ONYPHE",
    ]
    # A provider name without a trust level adds no provider label, as in the
    # scanner feed.
    assert indicators["198.51.100.42"]["labels"] == ["gn-callback-stage: stage 2"]

    existing = indicators["198.51.100.45"]
    assert "x_opencti_score" not in existing
    assert "description" not in existing
    assert existing["labels"] == ["gn-callback-stage: stage 2"]

    observables = sent_objects(helper, "ipv4-addr")
    assert observables["198.51.100.42"]["x_opencti_score"] == 75
    assert "x_opencti_score" not in observables["198.51.100.45"]

    relationships = [
        obj
        for call in helper.stix2_create_bundle.call_args_list
        for obj in call.args[0]
        if obj["type"] == "relationship"
    ]
    assert len(relationships) == 4
    helper.api.work.initiate_work.assert_called_once_with(
        helper.connect_id, "GreyNoise Feed - Callback IP Import"
    )
    helper.api.work.to_processed.assert_called_once()
    assert json.loads(indicators["198.51.100.42"].serialize())["created"] == (
        "2026-10-20T08:00:00.000Z"
    )


def test_callback_import_does_not_score_when_the_lookup_fails(connector, helper):
    helper.api.indicator.list.side_effect = RuntimeError("platform unavailable")

    run_callback(connector, helper)

    indicators = sent_objects(helper, "indicator")
    assert len(indicators) == 4
    assert all("x_opencti_score" not in item for item in indicators.values())
    warnings = [call.args[0] for call in helper.connector_logger.warning.call_args_list]
    assert any("could not be looked up" in message for message in warnings)


def test_callback_import_treats_scanner_feed_ips_as_existing(connector, helper):
    helper.api.indicator.list.return_value = []
    callback_csv = (
        CALLBACK_CSV.split("\r\n")[0]
        + "\r\n147.185.132.49,1,0,2026-10-20 08:00:00,2026-10-26 12:00:00,3,1,NL,,\r\n"
        "198.51.100.42,1,0,2026-10-20 08:00:00,2026-10-26 12:00:00,3,1,NL,,\r\n"
    )

    run_callback(connector, helper, csv_text=callback_csv, scanner_csv=FEED_CSV)

    lookup = helper.api.indicator.list.call_args.kwargs
    assert lookup["filters"]["filters"][0]["values"] == [
        "[ipv4-addr:value = '198.51.100.42']"
    ]
    callback_indicators = [
        obj
        for call in helper.stix2_create_bundle.call_args_list
        for obj in call.args[0]
        if obj["type"] == "indicator"
        and "gn-callback-stage: stage 2" in obj.get("labels", [])
    ]
    by_name = {item["name"]: item for item in callback_indicators}
    assert "x_opencti_score" not in by_name["147.185.132.49"]
    assert by_name["198.51.100.42"]["x_opencti_score"] == 75


def test_callback_import_skips_rows_at_or_before_the_checkpoint(connector, helper):
    helper.api.indicator.list.return_value = []
    # 12:00:00 and 13:30:00 are at or before the checkpoint, the rest are newer.
    run_callback(connector, helper, checkpoint="2026-10-26T13:30:00+00:00")

    assert set(sent_objects(helper, "indicator")) == {
        "198.51.100.44",
        "198.51.100.45",
    }
    lookup = helper.api.indicator.list.call_args.kwargs
    assert lookup["filters"]["filters"][0]["values"] == [
        "[ipv4-addr:value = '198.51.100.44']",
        "[ipv4-addr:value = '198.51.100.45']",
    ]
    state = helper.set_state.call_args.args[0]
    assert state["callback_most_recent_last_seen"] == "2026-10-26T15:45:30+00:00"


def test_callback_checkpoint_is_saved_without_dropping_scanner_state(connector, helper):
    run_callback(connector, helper)

    state = helper.set_state.call_args.args[0]
    assert state["callback_most_recent_last_seen"] == "2026-10-26T15:45:30+00:00"
    assert state["most_recent_last_seen"] == "2026-11-19T19:00:00+00:00"
    assert state["api_key_error"] is False
    assert state["last_run_timestamp"]


def test_callback_import_with_nothing_new_keeps_the_checkpoint(connector, helper):
    run_callback(connector, helper, checkpoint="2026-10-27T00:00:00+00:00")

    helper.send_stix2_bundle.assert_not_called()
    helper.api.work.initiate_work.assert_not_called()
    state = helper.set_state.call_args.args[0]
    assert state["callback_most_recent_last_seen"] == "2026-10-27T00:00:00+00:00"


def test_callback_import_skips_rows_without_a_valid_last_seen(connector, helper):
    helper.api.indicator.list.return_value = []
    csv_text = (
        CALLBACK_CSV.split("\r\n")[0] + "\r\n"
        "198.51.100.50,1,0,2026-10-20 08:00:00,,3,1,NL,,\r\n"
        "198.51.100.51,1,0,2026-10-20 08:00:00,not-a-date,3,1,NL,,\r\n"
        "198.51.100.52,1,0,2026-10-20 08:00:00,2026-10-26 12:00:00,3,1,NL,,\r\n"
    )

    run_callback(connector, helper, csv_text=csv_text)

    assert set(sent_objects(helper, "indicator")) == {"198.51.100.52"}
    warnings = [call.args[0] for call in helper.connector_logger.warning.call_args_list]
    assert (
        warnings.count(
            "GreyNoise callback row has no valid last_seen and will be skipped"
        )
        == 2
    )


def test_failed_callback_import_does_not_move_the_callback_checkpoint(
    connector, helper
):
    helper.api.indicator.list.return_value = []
    helper.send_stix2_bundle.side_effect = RuntimeError("queue unavailable")

    run_callback(connector, helper)

    for call in helper.set_state.call_args_list:
        assert "callback_most_recent_last_seen" not in call.args[0] or (
            call.args[0]["callback_most_recent_last_seen"] == CALLBACK_CHECKPOINT
        )
    helper.connector_logger.exception.assert_called_once()


def test_callback_import_requires_the_ip_column(connector, helper):
    run_callback(connector, helper, csv_text="other\r\n1\r\n")

    helper.send_stix2_bundle.assert_not_called()
    helper.connector_logger.exception.assert_called_once()


def test_process_keeps_scanner_state_when_callback_download_fails(connector, helper):
    connector.config.greynoise_feed.callback_enabled = True
    session = MagicMock()
    session.gnql_file_metadata.return_value = file_result(row_count=0, total_count=0)
    session.callback_file_metadata.side_effect = RequestFailure(
        403, {"message": "forbidden"}
    )
    with patch("connector.connector.GreyNoise", return_value=session):
        connector.process()

    state = helper.set_state.call_args.args[0]
    assert state["api_key_error"] is False
    session.callback_file.assert_not_called()


def test_process_leaves_a_provisioning_callback_file_for_the_next_run(
    connector, helper
):
    connector.config.greynoise_feed.callback_enabled = True
    session = MagicMock()
    session.gnql_file_metadata.return_value = file_result(row_count=0, total_count=0)
    session.callback_file_metadata.return_value = file_result(
        status="provisioning", retry_after=0, row_count=None
    )
    with (
        patch("connector.connector.GreyNoise", return_value=session),
        patch("connector.connector.time.sleep"),
    ):
        connector.process()

    assert session.callback_file_metadata.call_count == 5
    session.callback_file.assert_not_called()
    state = helper.set_state.call_args.args[0]
    assert state["api_key_error"] is False


def test_labels_are_trimmed_before_they_are_looked_up_or_created(connector, helper):
    labels = connector._process_labels("benign", " Netskope ", "2", "Netskope  ")

    assert labels == [
        "gn-classification: benign",
        "gn-benign-actor: Netskope",
        "gn-trust-level: commonly seen",
        "gn-provider: Netskope",
    ]
    created = [
        call.kwargs["value"]
        for call in helper.api.label.read_or_create_unchecked.call_args_list
    ]
    assert created == labels
    assert all(value == value.strip() for value in created)


def test_blank_actor_and_provider_do_not_create_labels(connector, helper):
    labels = connector._process_labels("benign", "   ", "2", "   ")

    assert labels == ["gn-classification: benign", "gn-trust-level: commonly seen"]


def test_create_custom_label_strips_and_caches_by_trimmed_name(connector, helper):
    connector.all_labels = []
    connector._create_custom_label("gn-provider: Censys ", "#57B9FF")
    connector._create_custom_label("gn-provider: Censys", "#57B9FF")
    connector._create_custom_label("   ", "#57B9FF")

    assert connector.all_labels == ["gn-provider: Censys", "gn-provider: Censys"]
    helper.api.label.read_or_create_unchecked.assert_called_once_with(
        value="gn-provider: Censys", color="#57B9FF"
    )


def test_parse_timestamp_treats_naive_values_as_utc(connector):
    parsed = connector._parse_timestamp("2026-11-19 19:35:28")

    assert parsed.tzinfo == timezone.utc
    assert parsed.isoformat() == "2026-11-19T19:35:28+00:00"
