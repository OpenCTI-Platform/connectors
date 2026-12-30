"""Tests for running lookups inside the key's quota (issue #115)."""

from unittest.mock import MagicMock

import pytest
from connector.exceptions import (
    WhisperAuthError,
    WhisperEntitlementError,
    WhisperQueryError,
    WhisperQuotaError,
    WhisperTransportError,
)
from connector.lookups import LookupRun
from connector.whisper_client import CypherResult, Quota, WhisperClient


@pytest.fixture
def client():
    mock = MagicMock(spec=WhisperClient)
    mock.get_quota.return_value = Quota()
    mock.execute_cypher.return_value = CypherResult(
        columns=["a"], rows=[{"a": 1}], statistics={"executionTimeMs": 4}
    )
    return mock


@pytest.fixture
def logger():
    return MagicMock()


@pytest.fixture
def run(client, logger):
    return LookupRun(client, logger, {"value": "example.test"})


def test_lookups_beyond_the_remaining_quota_are_skipped_and_logged(run, client, logger):
    client.get_quota.return_value = Quota(hourly_remaining=2, daily_remaining=90)
    run.start()
    assert [bool(run.rows(name, "Q")) for name in ("a", "b", "c", "d")] == [
        True,
        True,
        False,
        False,
    ]
    run.finish()
    assert client.execute_cypher.call_count == 2
    message, meta = logger.warning.call_args[0]
    assert message == "Whisper lookups skipped"
    assert meta["lookups"] == "c, d"
    assert run.status_suffix() == "; skipped to stay within quota: c, d"


def test_free_procedures_run_without_quota(run, client):
    client.get_quota.return_value = Quota(hourly_remaining=1)
    run.start()
    run.rows("a", "Q")
    assert run.rows("history", "Q", charged=False)


def test_spent_quota_stops_before_any_lookup(run, client):
    client.get_quota.return_value = Quota(
        hourly_remaining=40, daily_remaining=0, daily_reset_at="2026-12-23T00:00:00Z"
    )
    with pytest.raises(WhisperQuotaError, match="daily.*2026-12-23T00:00:00Z"):
        run.start()
    client.execute_cypher.assert_not_called()


def test_quota_spent_midway_keeps_the_result_and_stops(run, client):
    client.execute_cypher.side_effect = [
        client.execute_cypher.return_value,
        WhisperQuotaError("the hourly request quota is spent"),
    ]
    run.start()
    assert run.rows("a", "Q")
    assert run.rows("b", "Q") == []
    assert run.rows("c", "Q") == []
    run.finish()
    assert client.execute_cypher.call_count == 2
    assert run.status_suffix() == (
        "; stopped early: the hourly request quota is spent; not run: c; failed: b"
    )


def test_rejected_key_fails_the_run(run, client):
    client.get_quota.side_effect = WhisperAuthError("rejected the API key")
    with pytest.raises(WhisperAuthError):
        run.start()


def test_unreadable_quota_does_not_stop_the_run(run, client, logger):
    client.get_quota.side_effect = WhisperTransportError("timeout")
    run.start()
    assert run.rows("a", "Q")
    logger.warning.assert_called_once()


def test_missing_entitlement_is_named_and_the_rest_continues(run, client):
    ok = client.execute_cypher.return_value
    client.execute_cypher.side_effect = [WhisperEntitlementError("not entitled"), ok]
    run.start()
    assert run.rows("WHOIS contacts", "Q", contact_data=True) == []
    assert run.rows("b", "Q")
    run.finish()
    assert run.status_suffix() == "; not in the key's plan: WHOIS contacts"


def test_contact_lookup_is_not_sent_when_the_plan_lacks_it(run, client):
    client.get_quota.return_value = Quota(contact_data=False)
    run.start()
    assert run.rows("WHOIS contacts", "Q", contact_data=True) == []
    client.execute_cypher.assert_not_called()
    assert run.not_entitled == ["WHOIS contacts"]


def test_one_failing_lookup_does_not_stop_the_others(run, client):
    ok = client.execute_cypher.return_value
    client.execute_cypher.side_effect = [ok, WhisperQueryError("bad"), ok]
    run.start()
    assert run.rows("a", "Q") and not run.rows("b", "Q") and run.rows("c", "Q")
    run.finish()
    assert run.status_suffix() == "; failed: b"


def test_repeated_outage_stops_the_run(run, client):
    ok = client.execute_cypher.return_value
    down = WhisperTransportError("HTTP 503")
    client.execute_cypher.side_effect = [ok, down, down]
    run.start()
    for name in ("a", "b", "c", "d"):
        run.rows(name, "Q")
    run.finish()
    assert client.execute_cypher.call_count == 3
    assert run.skipped == ["d"]


def test_nothing_answered_raises_the_last_error(run, client):
    # Reporting "no data" for an outage would mislead the analyst.
    client.execute_cypher.side_effect = WhisperTransportError("HTTP 503")
    run.start()
    run.rows("a", "Q")
    with pytest.raises(WhisperTransportError, match="503"):
        run.finish()


def test_non_dict_rows_are_dropped(run, client):
    client.execute_cypher.return_value = CypherResult(
        columns=["a"], rows=["junk", None, {"a": 1}]
    )
    run.start()
    assert run.rows("a", "Q") == [{"a": 1}]
