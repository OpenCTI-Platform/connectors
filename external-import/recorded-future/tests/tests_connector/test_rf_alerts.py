import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, call, patch

import pytest
from rflib.pyrf import Alert, PrioritiedRule, RecordedFutureApiClient
from rflib.rf_alerts import RecordedFutureAlertConnector
from rflib.rf_client import RFSession

_RULE = PrioritiedRule(
    rule_id="rule-1",
    rule_name="Test Rule",
    rule_intelligence_goal="Test Goal",
)


def _make_alert(alert_id, alert_date="2025-01-01T00:00:00Z"):
    """Create a minimal Alert object for testing."""
    return Alert(
        alert_id=alert_id,
        alert_url="https://example.com",
        alert_date=alert_date,
        alert_title=f"Alert {alert_id}",
        alert_ai_insight="insight",
        alert_rf_rule=_RULE,
        alert_hits=[],
    )


def _build_connector(helper, rf_initial_lookback=48):
    """Build a connector instance with mocked internals."""
    rf_api = MagicMock()
    with patch.object(
        RecordedFutureAlertConnector, "__init__", lambda self, *a, **kw: None
    ):
        connector = RecordedFutureAlertConnector.__new__(RecordedFutureAlertConnector)
        connector.helper = helper
        connector.work_id = "work-1"
        connector.api_recorded_future = rf_api
        connector.opencti_default_severity = "low"
        connector.tlp = None
        connector.author = MagicMock()
        connector.update_rules = MagicMock()
        connector.alert_to_incident = MagicMock()
        connector.rf_initial_lookback = rf_initial_lookback
    return connector


def test_set_state_called_for_each_alert():
    """set_state must be called once per successfully processed alert."""
    # Given: 3 alerts to process
    helper = MagicMock()
    helper.get_state.return_value = {}
    helper.connect_name = "RecordedFuture"
    helper.connector_id = "connector-1"

    connector = _build_connector(helper)
    alerts = [_make_alert("a1"), _make_alert("a2"), _make_alert("a3")]
    connector.collect_alerts = MagicMock(return_value=alerts)

    # When: the connector runs
    connector.run()

    # Then: set_state is called once per alert
    assert helper.set_state.call_count == len(alerts)


def test_set_state_uses_alert_date():
    """set_state should persist each alert's date as last_processed_alert_date."""
    # Given: 2 alerts with distinct dates
    helper = MagicMock()
    helper.get_state.return_value = {}
    helper.connect_name = "RecordedFuture"
    helper.connector_id = "connector-1"

    connector = _build_connector(helper)
    alerts = [
        _make_alert("a1", alert_date="2025-06-01T10:00:00Z"),
        _make_alert("a2", alert_date="2025-06-02T12:00:00Z"),
    ]
    connector.collect_alerts = MagicMock(return_value=alerts)

    # When: the connector runs
    connector.run()

    # Then: each set_state call saves the alert's date with millisecond precision
    helper.set_state.assert_has_calls(
        [
            call({"last_processed_alert_date": "2025-06-01T10:00:00.000+00:00"}),
            call({"last_processed_alert_date": "2025-06-02T12:00:00.000+00:00"}),
        ]
    )


def test_migrates_old_state_key():
    """Old last_alerts_run key should be migrated to last_processed_alert_date."""
    # Given: state contains the old key name
    helper = MagicMock()
    helper.get_state.return_value = {"last_alerts_run": "2025-06-01T10:00:00"}
    helper.connect_name = "RecordedFuture"
    helper.connector_id = "connector-1"

    connector = _build_connector(helper)
    connector.collect_alerts = MagicMock(return_value=[])

    # When: the connector runs
    connector.run()

    # Then: old key is removed and value is migrated to the new key
    migration_call = helper.set_state.call_args_list[0]
    saved_state = migration_call.args[0]
    assert "last_alerts_run" not in saved_state
    assert saved_state["last_processed_alert_date"] == "2025-06-01T10:00:00"


def test_alerts_processed_in_chronological_order():
    """Alerts must be sorted by date before processing, even if collected out of order."""
    # Given: alerts collected in reverse chronological order
    helper = MagicMock()
    helper.get_state.return_value = {}
    helper.connect_name = "RecordedFuture"
    helper.connector_id = "connector-1"

    connector = _build_connector(helper)
    alerts = [
        _make_alert("a3", alert_date="2025-06-10T00:00:00Z"),
        _make_alert("a1", alert_date="2025-06-01T00:00:00Z"),
        _make_alert("a2", alert_date="2025-06-05T00:00:00Z"),
    ]
    connector.collect_alerts = MagicMock(return_value=alerts)

    # When: the connector runs
    connector.run()

    # Then: alerts are processed oldest-first
    processed_ids = [
        c.args[0].alert_id for c in connector.alert_to_incident.call_args_list
    ]
    assert processed_ids == ["a1", "a2", "a3"]


def test_checkpoint_excludes_last_processed_alert():
    """Checkpoint must equal the last alert's triggered time (ms precision).

    On the next run the API range ``(since,]`` naturally excludes this checkpoint.
    """
    # Given: an alert with millisecond-precision triggered time
    helper = MagicMock()
    helper.get_state.return_value = {}
    helper.connect_name = "RecordedFuture"
    helper.connector_id = "connector-1"

    connector = _build_connector(helper)
    alert = _make_alert("a1", alert_date="2025-09-23T12:03:58.567Z")
    connector.collect_alerts = MagicMock(return_value=[alert])

    # When: the connector runs
    connector.run()

    # Then: the saved checkpoint preserves the exact alert triggered time
    saved_state = helper.set_state.call_args_list[-1].args[0]
    saved_date = datetime.fromisoformat(saved_state["last_processed_alert_date"])
    alert_date = datetime.fromisoformat("2025-09-23T12:03:58.567Z")
    assert saved_date == alert_date


def test_triggered_param_uses_exclusive_start_and_millisecond_precision():
    """The triggered query parameter must use exclusive start '(' and millisecond precision."""
    # Given: a Recorded Future API client
    helper = MagicMock()
    rule = PrioritiedRule(
        rule_id="rule-1",
        rule_name="Test Rule",
        rule_intelligence_goal="Test Goal",
    )

    client = RecordedFutureApiClient.__new__(RecordedFutureApiClient)
    client.x_rf_token = "fake-token"
    client.base_url = "https://api.recordedfuture.com/"
    client.session = RFSession({})
    client.helper = helper

    fake_response = MagicMock()
    fake_response.json.return_value = {"data": [], "counts": {"total": 0}}

    # When: _raw_get_alerts is called with a timestamp that has sub-second precision
    since = datetime(2025, 9, 23, 12, 3, 58, 567000, tzinfo=timezone.utc)
    with patch("rflib.pyrf.RFSession.get", return_value=fake_response) as mock_get:
        client._raw_get_alerts(rule=rule, triggered_since=since)

        # Then: triggered param uses exclusive start bracket with milliseconds
        params = mock_get.call_args.kwargs["params"]
        assert params["triggered"] == "(2025-09-23T12:03:58.567Z,]"


def test_raw_get_alerts_sends_sort_params():
    """_raw_get_alerts must request alerts sorted by triggered date ascending."""
    # Given: a Recorded Future API client
    helper = MagicMock()
    rule = PrioritiedRule(
        rule_id="rule-1",
        rule_name="Test Rule",
        rule_intelligence_goal="Test Goal",
    )

    client = RecordedFutureApiClient.__new__(RecordedFutureApiClient)
    client.x_rf_token = "fake-token"
    client.base_url = "https://api.recordedfuture.com/"
    client.session = RFSession({})
    client.helper = helper

    fake_response = MagicMock()
    fake_response.json.return_value = {"data": [], "counts": {"total": 0}}

    # When: _raw_get_alerts is called
    with patch("rflib.pyrf.RFSession.get", return_value=fake_response) as mock_get:
        client._raw_get_alerts(
            rule=rule,
            triggered_since=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )

        # Then: request includes orderby=triggered and direction=asc
        params = mock_get.call_args.kwargs["params"]
        assert params["orderby"] == "triggered"
        assert params["direction"] == "asc"


def test_first_run_uses_initial_lookback():
    """On first run (no state), collect_alerts must use now - rf_initial_lookback hours."""
    # Given: no prior state and a specific lookback
    helper = MagicMock()
    helper.get_state.return_value = {}
    helper.connect_name = "RecordedFuture"
    helper.connector_id = "connector-1"

    lookback_hours = 72
    connector = _build_connector(helper, rf_initial_lookback=lookback_hours)
    connector.collect_alerts = MagicMock(return_value=[])

    # When: the connector runs
    before = datetime.now(tz=timezone.utc)
    connector.run()
    after = datetime.now(tz=timezone.utc)

    # Then: collect_alerts was called with a 'since' approximately now - lookback
    since_arg = connector.collect_alerts.call_args.kwargs["since"]
    expected_earliest = before - timedelta(hours=lookback_hours)
    expected_latest = after - timedelta(hours=lookback_hours)
    assert expected_earliest <= since_arg <= expected_latest


def _build_real_alert_connector(extract_iocs_from_text=False):
    """Connector whose alert_to_incident is real, and whose bundle can be read back."""
    helper = MagicMock()
    with patch.object(
        RecordedFutureAlertConnector, "__init__", lambda self, *a, **kw: None
    ):
        connector = RecordedFutureAlertConnector.__new__(RecordedFutureAlertConnector)
    connector.helper = helper
    connector.work_id = "work-1"
    connector.opencti_default_severity = "low"
    connector.tlp = None
    connector.author = RecordedFutureAlertConnector._create_author()
    connector.stix_channels = []
    connector.extract_iocs_from_text = extract_iocs_from_text
    return connector


def _hit(fragment="", entities=(), primary_entity=None):
    return {
        "id": "hit-1",
        "fragment": fragment,
        "primary_entity": primary_entity,
        "entities": list(entities),
        "document": {
            "title": "doc",
            "url": None,
            "source": {"id": "s", "name": None, "type": "t"},
            "authors": [],
        },
    }


def _bundled_objects(connector, hits):
    alert = _make_alert("a1")
    alert.alert_hits = hits
    connector.alert_to_incident(alert)
    bundle = json.loads(connector.helper.send_stix2_bundle.call_args.args[0])
    return bundle["objects"]


def test_alert_models_hash_vulnerability_and_primary_entity():
    """Hashes, CVEs and the primary entity of a hit become STIX objects (issue #5992)."""
    # Given a hit with a hash and a CVE entity, and an IP as primary entity
    connector = _build_real_alert_connector()
    hit = _hit(
        entities=[
            {"type": "Hash", "name": "a" * 64},
            {"type": "CyberVulnerability", "name": "CVE-2024-0001"},
        ],
        primary_entity={"type": "IpAddress", "name": "8.8.4.4"},
    )

    # When the alert is converted
    objects = _bundled_objects(connector, [hit])

    # Then each one is modelled and linked to the incident
    assert [o["hashes"] for o in objects if o["type"] == "file"] == [
        {"SHA-256": "a" * 64}
    ]
    assert [o["name"] for o in objects if o["type"] == "vulnerability"] == [
        "CVE-2024-0001"
    ]
    assert [o["value"] for o in objects if o["type"] == "ipv4-addr"] == ["8.8.4.4"]


@pytest.mark.parametrize("extract_iocs_from_text, expected", [(True, 1), (False, 0)])
def test_alert_extracts_iocs_from_fragment_only_when_enabled(
    extract_iocs_from_text, expected
):
    """IOCs of a fragment that RF did not tag are imported when enabled (issue #5992)."""
    # Given a fragment holding an IP that is not tagged
    connector = _build_real_alert_connector(extract_iocs_from_text)

    # When the alert is converted
    objects = _bundled_objects(connector, [_hit(fragment="C2 at 8[.]8[.]4[.]4")])

    # Then the IP is an observable only when enabled
    assert len([o for o in objects if o["type"] == "ipv4-addr"]) == expected


def test_alert_fragment_hashes_are_not_extracted():
    """A hash of a fragment can be a password hash: it never becomes a File."""
    connector = _build_real_alert_connector(True)

    objects = _bundled_objects(connector, [_hit(fragment="jdoe:" + "b" * 32)])

    assert not [o for o in objects if o["type"] == "file"]
