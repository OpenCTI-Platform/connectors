import importlib.metadata
import logging
import traceback

import pytest
import requests
import responses
from connector import whisper_client
from connector.exceptions import (
    WhisperAuthError,
    WhisperEntitlementError,
    WhisperQueryError,
    WhisperQuotaError,
    WhisperTransportError,
)
from connector.whisper_client import CypherResult, WhisperClient

URL = "https://api.whisper.test/api/query"


def _ok(rows=None, columns=None, statistics=None):
    """Build a minimal valid Whisper response body."""
    return {
        "success": True,
        "columns": columns if columns is not None else [],
        "rows": rows if rows is not None else [],
        "statistics": statistics if statistics is not None else {},
    }


@pytest.fixture
def client():
    # Disable retry backoff in tests so they run fast.
    return WhisperClient(
        api_url="https://api.whisper.test",
        api_key="test-key",
        max_retries=2,
        backoff_factor=0,
    )


@responses.activate
def test_execute_cypher_success_returns_full_result(client):
    body = _ok(
        columns=["n", "r", "m"],
        rows=[
            {
                "n": {"nodeId": "1", "label": "IPV4", "name": "8.8.8.8"},
                "r": {"type": "BELONGS_TO"},
                "m": {
                    "nodeId": "2",
                    "label": "REGISTERED_PREFIX",
                    "name": "8.8.8.0/24",
                },
            }
        ],
        statistics={"rowCount": 1, "executionTimeMs": 3},
    )
    responses.add(responses.POST, URL, json=body, status=200)

    result = client.execute_cypher("MATCH (n)-[r]-(m) RETURN n, r, m LIMIT 1")
    assert isinstance(result, CypherResult)
    assert result.columns == ["n", "r", "m"]
    assert len(result.rows) == 1
    assert result.rows[0]["n"]["name"] == "8.8.8.8"
    assert result.statistics == {"rowCount": 1, "executionTimeMs": 3}


@responses.activate
def test_execute_cypher_defaults_when_optional_fields_missing(client):
    # Body without `columns` or `statistics` should still parse cleanly.
    responses.add(responses.POST, URL, json={"success": True, "rows": []}, status=200)
    result = client.execute_cypher("MATCH (n) RETURN n LIMIT 1")
    assert result.columns == []
    assert result.rows == []
    assert result.statistics == {}


@responses.activate
def test_execute_cypher_success_false_raises_query_error(client):
    responses.add(
        responses.POST,
        URL,
        json={"success": False, "error": "syntax error at position 7", "rows": []},
        status=200,
    )
    with pytest.raises(WhisperQueryError, match="success=false"):
        client.execute_cypher("BAD")


@responses.activate
def test_execute_cypher_sends_api_key_header(client):
    responses.add(responses.POST, URL, json=_ok(), status=200)
    client.execute_cypher("MATCH (n) RETURN n")
    assert responses.calls[0].request.headers["X-API-Key"] == "test-key"


@responses.activate
def test_execute_cypher_sends_query_and_params(client):
    responses.add(responses.POST, URL, json=_ok(), status=200)
    client.execute_cypher("MATCH (n {name: $name}) RETURN n", {"name": "8.8.8.8"})
    body = responses.calls[0].request.body
    assert b'"query":' in body
    assert (
        b'"params": {"name": "8.8.8.8"}' in body
        or b'"params":{"name":"8.8.8.8"}' in body
    )


@responses.activate
def test_execute_cypher_401_raises_auth_error(client):
    responses.add(responses.POST, URL, json={"error": "bad key"}, status=401)
    with pytest.raises(WhisperAuthError):
        client.execute_cypher("MATCH (n) RETURN n")


@responses.activate
def test_execute_cypher_403_raises_auth_error(client):
    responses.add(responses.POST, URL, json={"error": "forbidden"}, status=403)
    with pytest.raises(WhisperAuthError):
        client.execute_cypher("MATCH (n) RETURN n")


@responses.activate
def test_execute_cypher_400_raises_query_error(client):
    responses.add(responses.POST, URL, json={"error": "bad cypher"}, status=400)
    with pytest.raises(WhisperQueryError):
        client.execute_cypher("BAD")


@responses.activate
def test_execute_cypher_5xx_retried_then_raises_transport_error(client):
    # max_retries=2 → 1 initial + 2 retries = 3 attempts total
    for _ in range(3):
        responses.add(responses.POST, URL, json={"error": "internal"}, status=503)
    with pytest.raises(WhisperTransportError):
        client.execute_cypher("MATCH (n) RETURN n")
    assert len(responses.calls) == 3


@responses.activate
def test_execute_cypher_recovers_after_5xx_then_200(client):
    responses.add(responses.POST, URL, status=503)
    responses.add(responses.POST, URL, json=_ok(rows=[{"ok": True}]), status=200)
    result = client.execute_cypher("MATCH (n) RETURN n")
    assert result.rows == [{"ok": True}]
    assert len(responses.calls) == 2


@responses.activate
def test_execute_cypher_connection_error_raises_transport_error(client):
    for _ in range(3):
        responses.add(
            responses.POST, URL, body=requests.ConnectionError("network down")
        )
    with pytest.raises(WhisperTransportError):
        client.execute_cypher("MATCH (n) RETURN n")


@responses.activate
def test_execute_cypher_non_json_body_raises_query_error(client):
    responses.add(responses.POST, URL, body="not json", status=200)
    with pytest.raises(WhisperQueryError):
        client.execute_cypher("MATCH (n) RETURN n")


@responses.activate
def test_execute_cypher_unexpected_rows_shape_raises_query_error(client):
    responses.add(
        responses.POST,
        URL,
        json={"success": True, "rows": {"not": "a list"}},
        status=200,
    )
    with pytest.raises(WhisperQueryError, match="'rows' shape"):
        client.execute_cypher("MATCH (n) RETURN n")


@responses.activate
def test_execute_cypher_unexpected_columns_shape_raises_query_error(client):
    responses.add(
        responses.POST,
        URL,
        json={"success": True, "rows": [], "columns": "not a list"},
        status=200,
    )
    with pytest.raises(WhisperQueryError, match="'columns' shape"):
        client.execute_cypher("MATCH (n) RETURN n")


@responses.activate
def test_api_key_never_logged(client, caplog):
    responses.add(responses.POST, URL, json=_ok(), status=200)
    with caplog.at_level(logging.DEBUG, logger="connector.whisper_client"):
        client.execute_cypher("MATCH (n) RETURN n")
    for record in caplog.records:
        assert "test-key" not in record.getMessage()


def test_init_rejects_empty_url():
    with pytest.raises(ValueError):
        WhisperClient(api_url="", api_key="x")


def test_init_rejects_empty_key():
    with pytest.raises(ValueError):
        WhisperClient(api_url="https://x", api_key="")


def test_init_strips_trailing_slash():
    c = WhisperClient(api_url="https://api.whisper.test/", api_key="k")
    assert c.api_url == "https://api.whisper.test"


@responses.activate
def test_context_manager_closes_session(client):
    responses.add(responses.POST, URL, json=_ok(), status=200)
    with client as c:
        c.execute_cypher("MATCH (n) RETURN n")
    # Session is closed; another request would re-open connections but the
    # session object itself should still be usable post-close. Just verify
    # no exception leaked from __exit__.


# --- 429-aware backoff (issue #30) ----------------------------------------


@responses.activate
def test_execute_cypher_429_retried_then_recovers_after_200(client):
    # Three consecutive 429s with Retry-After: 0 (instant, keeps the test
    # fast) followed by a 200 — urllib3 should burn through the 429s and
    # surface the 200 body without raising.
    for _ in range(3):
        responses.add(
            responses.POST,
            URL,
            json={"error": "rate limited"},
            status=429,
            headers={"Retry-After": "0"},
        )
    responses.add(responses.POST, URL, json=_ok(rows=[{"ok": True}]), status=200)

    # The default client fixture caps retries at 2; we need at least 3 retries
    # to clear three 429s before reaching the 200. Build a dedicated client.
    c = WhisperClient(
        api_url="https://api.whisper.test",
        api_key="test-key",
        max_retries=3,
        backoff_factor=0,
    )
    result = c.execute_cypher("MATCH (n) RETURN n")
    assert result.rows == [{"ok": True}]
    assert len(responses.calls) == 4


@responses.activate
def test_execute_cypher_quota_exhaustion_raises_transport_error(client):
    # Issue #30 AC: ten 429s in a row (i.e. retries exhausted) must raise
    # WhisperTransportError, NOT WhisperQueryError. The error-class
    # distinction is what lets QA bucket this as a quota incident instead
    # of a malformed-Cypher bug.
    for _ in range(10):
        responses.add(
            responses.POST,
            URL,
            json={"error": "rate limited"},
            status=429,
            headers={"Retry-After": "0"},
        )
    with pytest.raises(WhisperTransportError, match="rate-limited"):
        client.execute_cypher("MATCH (n) RETURN n")


@responses.activate
def test_execute_cypher_429_emits_info_log_per_retry(caplog):
    # Each retry on a 429 should produce one info-level log line so admins
    # can correlate quota spikes with enrichment failures. Three 429s →
    # three info lines, then a 200 closes out cleanly.
    for _ in range(3):
        responses.add(
            responses.POST,
            URL,
            status=429,
            headers={"Retry-After": "0"},
        )
    responses.add(responses.POST, URL, json=_ok(), status=200)

    c = WhisperClient(
        api_url="https://api.whisper.test",
        api_key="test-key",
        max_retries=3,
        backoff_factor=0,
    )
    with caplog.at_level(logging.INFO, logger="connector.whisper_client"):
        c.execute_cypher("MATCH (n) RETURN n")
    rate_limit_lines = [
        r for r in caplog.records if "rate-limited (HTTP 429)" in r.getMessage()
    ]
    assert len(rate_limit_lines) == 3
    assert all(r.levelname == "INFO" for r in rate_limit_lines)
    # Retry-After value must surface in the log so admins can see how long
    # Whisper asked us to back off for.
    assert all("Retry-After=0" in r.getMessage() for r in rate_limit_lines)


@responses.activate
def test_every_request_identifies_the_connector(client, monkeypatch):
    monkeypatch.setenv("CONNECTOR_VERSION", "1.2.3")
    responses.add(responses.POST, URL, json=_ok(), status=200)
    client.execute_cypher("MATCH (n) RETURN n LIMIT 1")
    headers = responses.calls[0].request.headers
    assert headers["User-Agent"] == "whisper-opencti/1.2.3"
    assert headers["X-Whisper-Client"] == "whisper-opencti"
    assert headers["X-Whisper-Client-Version"] == "1.2.3"


@responses.activate
def test_every_query_declares_the_connector_read_only(client):
    responses.add(responses.POST, URL, json=_ok(), status=200)
    client.execute_cypher("MATCH (n) RETURN n LIMIT 1")
    assert responses.calls[0].request.headers["X-Whisper-Read-Only"] == "true"


@responses.activate
def test_client_version_is_the_pycti_version_when_the_image_set_none(
    client, monkeypatch
):
    # The OpenCTI connectors image sets no CONNECTOR_VERSION; its release pins
    # pycti to the OpenCTI version, so that is what the headers report.
    monkeypatch.delenv("CONNECTOR_VERSION", raising=False)
    responses.add(responses.POST, URL, json=_ok(), status=200)
    client.execute_cypher("MATCH (n) RETURN n LIMIT 1")
    headers = responses.calls[0].request.headers
    pycti_version = importlib.metadata.version("pycti")
    assert headers["User-Agent"] == f"whisper-opencti/{pycti_version}"
    assert headers["X-Whisper-Client-Version"] == pycti_version


@responses.activate
def test_client_version_is_dev_without_a_version_or_pycti(client, monkeypatch):
    monkeypatch.delenv("CONNECTOR_VERSION", raising=False)
    monkeypatch.setattr(whisper_client, "_PYCTI_VERSION", None)
    responses.add(responses.POST, URL, json=_ok(), status=200)
    client.execute_cypher("MATCH (n) RETURN n LIMIT 1")
    headers = responses.calls[0].request.headers
    assert headers["User-Agent"] == "whisper-opencti/dev"
    assert headers["X-Whisper-Client-Version"] == "dev"


def test_installed_version_of_a_missing_package_is_none():
    assert whisper_client._installed_version("not-an-installed-package") is None


# --- Entitlement, quota and rejected keys (issue #115) ------------------------


@responses.activate
@pytest.mark.parametrize("reason", ["not-entitled", "pl_not_entitled"])
def test_403_not_entitled_is_not_a_rejected_key(client, reason):
    responses.add(
        responses.POST,
        URL,
        json={"title": "Not Entitled", "reason": reason, "detail": "No contact data."},
        status=403,
    )
    with pytest.raises(WhisperEntitlementError, match="not entitled.*No contact data"):
        client.execute_cypher("MATCH (n) RETURN n.name")


@responses.activate
def test_empty_answer_with_entitlement_advisory_raises(client):
    # The API answers 200 with no rows, which would read as "no data exists".
    body = _ok() | {"advisories": [{"kind": "contact-data-not-entitled"}]}
    responses.add(responses.POST, URL, json=body, status=200)
    with pytest.raises(WhisperEntitlementError, match="not entitled to contact data"):
        client.execute_cypher("MATCH (n) RETURN n.name")


@responses.activate
def test_other_advisories_and_partial_answers_pass(client):
    body = _ok(rows=[{"a": 1}]) | {
        "advisories": [{"kind": "contact-data-not-entitled"}, "junk"]
    }
    responses.add(responses.POST, URL, json=body, status=200)
    assert client.execute_cypher("Q").rows == [{"a": 1}]
    empty = _ok() | {"advisories": [{"kind": "context-truncated"}, None]}
    responses.replace(responses.POST, URL, json=empty, status=200)
    assert client.execute_cypher("Q").rows == []


@responses.activate
def test_401_says_the_key_was_rejected(client):
    responses.add(
        responses.POST,
        URL,
        json={"reason": "key_unknown", "detail": "Unknown key."},
        status=401,
    )
    with pytest.raises(WhisperAuthError, match="rejected the API key.*Unknown key"):
        client.execute_cypher("Q")


@responses.activate
def test_long_retry_after_is_not_waited_for(client):
    # A spent hourly quota asks for up to an hour. One request, no retries.
    responses.add(
        responses.POST,
        URL,
        status=429,
        headers={
            "Retry-After": "3000",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "1797980400",
        },
    )
    with pytest.raises(WhisperQuotaError) as exc:
        client.execute_cypher("Q")
    assert "hourly request quota" in str(exc.value)
    assert "resets at 2026-12-22T23:00:00Z" in str(exc.value)
    assert len(responses.calls) == 1


@responses.activate
def test_daily_quota_and_unknown_limits_are_named(client):
    responses.add(
        responses.POST,
        URL,
        status=429,
        headers={"Retry-After": "3000", "X-DailyLimit-Remaining": "0"},
    )
    with pytest.raises(WhisperQuotaError, match="daily request quota"):
        client.execute_cypher("Q")
    responses.replace(responses.POST, URL, status=429, headers={"Retry-After": "90"})
    with pytest.raises(WhisperQuotaError, match="retry after 90s"):
        client.execute_cypher("Q")


@responses.activate
def test_get_quota_reads_limits(client):
    rows = [
        {"key": "plan", "value": "FREE"},
        {"key": "hourlyRemaining", "value": 74},
        {"key": "hourlyResetAt", "value": "2026-12-22T23:00:00Z"},
        {"key": "dailyRemaining", "value": 12},
        {"key": "dailyResetAt", "value": "2026-12-23T00:00:00Z"},
        {"key": "contactData", "value": False},
    ]
    responses.add(responses.POST, URL, json=_ok(rows=rows), status=200)
    quota = client.get_quota()
    assert quota.remaining == 12
    assert quota.contact_data is False


@responses.activate
def test_get_quota_unlimited_plan(client):
    rows = [
        {"key": "hourlyRemaining", "value": "unlimited"},
        {"key": "dailyRemaining", "value": "unlimited"},
        {"key": "contactData", "value": True},
    ]
    responses.add(responses.POST, URL, json=_ok(rows=rows), status=200)
    assert client.get_quota().remaining is None


@responses.activate
@pytest.mark.parametrize(
    "advisory",
    [
        {"kind": "dns-history-coverage", "coverage": "plane-not-ready"},
        {"kind": "dns-history-coverage", "coverage": "plane-unattached"},
        {"kind": "history-unavailable", "resolved": "timeout"},
        {"kind": "vdp-plane-not-ready", "coverage": "no-coverage"},
    ],
)
def test_empty_answer_of_a_server_that_could_not_look_is_an_error(client, advisory):
    responses.add(responses.POST, URL, json=_ok() | {"advisories": [advisory]})
    with pytest.raises(WhisperQueryError, match="could not answer"):
        client.execute_cypher("Q")


@responses.activate
@pytest.mark.parametrize("coverage", ["anchor-absent", "no-findings"])
def test_empty_answer_of_a_server_that_did_look_is_no_error(client, coverage):
    advisory = {"kind": "dns-history-coverage", "coverage": coverage}
    responses.add(responses.POST, URL, json=_ok() | {"advisories": [advisory]})
    assert client.execute_cypher("Q").rows == []


@responses.activate
def test_long_wait_on_an_outage_is_not_sat_out(client):
    responses.add(responses.POST, URL, status=503, headers={"Retry-After": "3600"})
    with pytest.raises(WhisperTransportError, match="503"):
        client.execute_cypher("Q")
    assert len(responses.calls) == 1


def test_unsendable_key_is_not_quoted_in_the_error():
    client = WhisperClient(api_url="https://api.whisper.test", api_key="se\ncret")
    with pytest.raises(WhisperAuthError) as exc:
        client.execute_cypher("Q")
    printed = "".join(traceback.format_exception(exc.value))
    assert "cret" not in printed
