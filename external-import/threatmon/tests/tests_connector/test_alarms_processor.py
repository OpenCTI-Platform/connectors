"""End-to-end alarm runs against the mock External API (SDK pipeline, fake helper)."""

import threading
import time
from datetime import timedelta

import pytest
from conftest import TEST_EXTERNAL_KEY, ContainerKilled, make_settings, run_once
from connector import ConnectorState, ThreatMonConnector
from connector.data_processors import AlarmsProcessor
from mock.mock_external import alarm, breach_alarm
from threatmon_client import ThreatMonAccessError, ThreatMonExternalClient


def client_for(mock, **kwargs):
    kwargs.setdefault("rate_limit", None)
    kwargs.setdefault("auth_retry_delay", 0)
    kwargs.setdefault("max_retries", 0)
    return ThreatMonExternalClient(
        base_url=mock.url, api_key=TEST_EXTERNAL_KEY, **kwargs
    )


def build(mock, helper, **options):
    settings = make_settings(
        ioc_api_key=None,
        external_api_key=TEST_EXTERNAL_KEY,
        external_api_url=mock.url,
        **options
    )
    processor = AlarmsProcessor(client=client_for(mock))
    state = ConnectorState()
    connector = ThreatMonConnector(
        settings=settings, state=state, data_processors=[processor]
    )
    state.inject_dependencies(helper)
    processor.inject_dependencies(settings=settings, helper=helper, state=state)
    processor.post_init()
    return connector


def incidents(helper):
    return [o for o in helper.sent_objects("incident")]


def test_first_run_imports_alarms_changed_in_the_window(mock_external, fake_helper):
    now = mock_external.now
    mock_external.put(alarm(100, now - timedelta(days=10)))  # outside P7D
    for code in range(101, 126):  # 25 alarms -> 3 pages
        mock_external.put(alarm(code, now - timedelta(hours=1, seconds=-code)))
    run_once(build(mock_external, fake_helper))

    names = {i["name"] for i in incidents(fake_helper)}
    assert len(names) == 25 and not any("#100]" in n for n in names)
    cursor = fake_helper.stored_state["alarms"]
    assert cursor["code"] == 125 and cursor["resume"] is None
    assert (
        cursor["updated"] == mock_external.alarms[125]["lastUpdateDate"]
    )  # exact server string
    # Pages 2+ use the keyset of the last row.
    queries = [r["query"] for r in mock_external.alarm_requests()]
    assert "afterAlarmCode" not in queries[0]
    assert queries[1]["afterAlarmCode"] == "110"
    assert (
        queries[1]["lastUpdateStartDate"] == mock_external.alarms[110]["lastUpdateDate"]
    )


def test_status_change_and_late_approved_alarm_are_caught(mock_external, fake_helper):
    now = mock_external.now
    mock_external.put(alarm(200, now - timedelta(hours=2)))
    connector = build(mock_external, fake_helper)
    run_once(connector)
    assert len(incidents(fake_helper)) == 1

    # A status change, and an older alarm approved late (old code, new date).
    mock_external.update(200, status="Resolved")
    mock_external.put(
        alarm(
            150,
            now - timedelta(days=30),
            lastUpdateDate=mock_external.alarms[200]["lastUpdateDate"],
        )
    )
    run_once(connector)
    sent = incidents(fake_helper)
    assert (
        "- Status: Resolved" in sent[-2]["description"]
        or "- Status: Resolved" in sent[-1]["description"]
    )
    assert any("#150]" in i["name"] for i in sent)
    # The same incident ID is updated, not duplicated.
    assert len({i["id"] for i in sent}) == 2


def test_lookback_catches_a_change_indexed_late_and_out_of_order(
    mock_external, fake_helper
):
    now = mock_external.now
    mock_external.put(alarm(300, now - timedelta(minutes=30)))
    connector = build(mock_external, fake_helper)
    run_once(connector)

    # 301 changed before 302, but the index shows 302 first (seen live: the
    # change index is 1-6 minutes late and not in change order).
    late = mock_external.put(alarm(301, now - timedelta(minutes=10)))
    late["_visible_at"] = (now + timedelta(hours=1)).isoformat()
    mock_external.put(alarm(302, now - timedelta(minutes=5)))
    run_once(connector)
    assert fake_helper.stored_state["alarms"]["code"] == 302  # cursor past 301's date

    del late["_visible_at"]  # now indexed
    run_once(connector)
    codes = {i["name"].split("#")[1].split("]")[0] for i in incidents(fake_helper)}
    assert codes == {"300", "301", "302"}


def test_unchanged_alarms_reread_by_the_lookback_are_not_resent(
    mock_external, fake_helper
):
    mock_external.put(alarm(400, mock_external.now - timedelta(minutes=10)))
    connector = build(mock_external, fake_helper)
    run_once(connector)
    run_once(connector)
    assert len(incidents(fake_helper)) == 1
    # A mass lastUpdateDate refresh with the same content is not re-sent either.
    mock_external.update(400)
    run_once(connector)
    assert len(incidents(fake_helper)) == 1


def test_page_budget_saves_resume_and_continues_without_lookback(
    mock_external, fake_helper
):
    now = mock_external.now
    for code in range(500, 535):  # 35 alarms, budget 2 pages
        mock_external.put(alarm(code, now - timedelta(hours=1, seconds=-code)))
    connector = build(mock_external, fake_helper, alarms_max_pages_per_run=2)
    run_once(connector)
    cursor = fake_helper.stored_state["alarms"]
    assert len(incidents(fake_helper)) == 20
    assert cursor["resume"] == {
        "updated": mock_external.alarms[519]["lastUpdateDate"],
        "code": 519,
    }

    run_once(connector)
    first_query = [r["query"] for r in mock_external.alarm_requests()][2]
    assert first_query["afterAlarmCode"] == "519"  # resumed, no lookback
    run_once(connector)
    assert len({i["name"] for i in incidents(fake_helper)}) == 35


def test_crash_while_sending_keeps_the_cursor_before_the_failed_page(
    mock_external, fake_helper
):
    now = mock_external.now
    for code in range(600, 620):
        mock_external.put(alarm(code, now - timedelta(hours=1, seconds=-code)))
    connector = build(mock_external, fake_helper)
    fake_helper.fail_send_on = {2}
    run_once(connector)
    assert fake_helper.stored_state["alarms"]["code"] == 609
    run_once(connector)
    names = {i["name"] for i in incidents(fake_helper)}
    assert len(names) == 20


def test_killed_container_keeps_the_progress_of_the_sent_pages(
    mock_external, fake_helper
):
    now = mock_external.now
    for code in range(600, 630):
        mock_external.put(alarm(code, now - timedelta(hours=1, seconds=-code)))
    fake_helper.kill_on = {3}
    with pytest.raises(ContainerKilled):
        run_once(build(mock_external, fake_helper))
    assert fake_helper.stored_state["alarms"]["code"] == 619

    run_once(build(mock_external, fake_helper))
    assert len({i["name"] for i in incidents(fake_helper)}) == 30


def test_filters_by_severity_category_and_status(mock_external, fake_helper):
    now = mock_external.now
    mock_external.put(alarm(700, now, severity="Information"))
    mock_external.put(alarm(701, now, severity="High", status="Ignore"))
    mock_external.put(breach_alarm(702, now))
    mock_external.put(alarm(703, now, severity="Critical", status="In Progress"))
    connector = build(
        mock_external,
        fake_helper,
        alarms_min_severity="low",
        alarms_statuses="Open,InProgress",
        alarms_categories="Phishing Monitoring",
    )
    run_once(connector)
    assert [i["name"].split("]")[0] for i in incidents(fake_helper)] == [
        "[ThreatMon #703"
    ]
    # Filtered alarms still move the cursor.
    assert fake_helper.stored_state["alarms"]["code"] == 703


def test_case_mode(mock_external, fake_helper):
    mock_external.put(alarm(800, mock_external.now))
    run_once(build(mock_external, fake_helper, alarms_as="case"))
    assert len(fake_helper.sent_objects("case-incident")) == 1


def test_wrong_key_fails_with_both_causes_and_keeps_the_cursor(
    mock_external, fake_helper
):
    mock_external.api_key = "renewed"
    connector = build(mock_external, fake_helper)
    run_once(connector)
    assert not fake_helper.bundles
    assert not fake_helper.stored_state.get("last_run")
    with pytest.raises(ThreatMonAccessError) as err:
        client_for(mock_external).get_alarms_page("2026-12-01T00:00:00.000000Z")
    message = str(err.value)
    assert "External API Key" in message and "whitelisted" in message
    assert TEST_EXTERNAL_KEY not in message


def test_unknown_customer_name_is_named_in_the_hint(mock_external):
    with pytest.raises(ThreatMonAccessError) as err:
        client_for(mock_external, customer_name="Nope").get_alarms_page(
            "2026-12-01T00:00:00.000000Z"
        )
    assert "THREATMON_CUSTOMER_NAME" in str(err.value)
    assert (
        client_for(mock_external, customer_name="Sub Company").get_alarms_page(
            "2026-12-01T00:00:00.000000Z"
        )
        == []
    )
    assert mock_external.requests[-1]["query"]["customerName"] == "Sub Company"


def test_a_single_transient_403_is_retried_once(mock_external):
    mock_external.blanket_403 = True
    client = client_for(mock_external, auth_retry_delay=0.2)

    def recover():
        time.sleep(0.1)
        mock_external.blanket_403 = False

    threading.Thread(target=recover).start()
    assert client.check_access() == {}
    assert len(mock_external.requests) == 2


def test_client_sends_key_header_and_user_agent_and_strips_v1(mock_external):
    client = ThreatMonExternalClient(
        base_url=mock_external.url + "/v1/", api_key=TEST_EXTERNAL_KEY, rate_limit=None
    )
    client.check_access()
    request = mock_external.requests[-1]
    assert request["path"].endswith("/api/threatmon/external/v1/alarm/status")
    assert request["headers"]["X-COMPANY-API-KEY"] == TEST_EXTERNAL_KEY
    assert request["headers"]["User-Agent"].startswith("threatmon-opencti/")


def test_rate_limiter_keeps_under_10_requests_per_10_seconds(mock_external):
    client = client_for(mock_external, rate_limit=10)
    started = time.monotonic()
    for _ in range(11):
        client.get_alarms_page(
            "2026-12-01T00:00:00.000000Z"
        )  # the mock answers 429 above the limit
    assert time.monotonic() - started >= 9


def test_throttle_never_allows_more_than_the_limit_in_any_window():
    from threatmon_client.external_client import SlidingWindowThrottle

    clock = [0.0]
    calls: list[float] = []

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    throttle = SlidingWindowThrottle(10, 10.0, clock=lambda: clock[0], sleep=sleep)
    # 9.9 s of idle requests, then a burst around where a fixed window would reset.
    for gap in [0.0] * 5 + [9.9] + [0.0] * 30:
        clock[0] += gap
        throttle.wait()
        calls.append(clock[0])
    for i, start in enumerate(calls):
        in_window = [t for t in calls[i:] if t - start < 10.0]
        assert len(in_window) <= 10


def test_redirect_is_not_followed_and_the_key_is_not_sent_elsewhere(mock_external):
    # requests keeps X-COMPANY-API-KEY on a redirect to another host (it only
    # strips Authorization), so the client never follows one.
    from mock.mock_external import MockExternalApi
    from threatmon_client import ThreatMonInvalidResponseError

    other = MockExternalApi().start()
    try:
        mock_external.redirect_to = other.url.replace("127.0.0.1", "localhost")
        with pytest.raises(ThreatMonInvalidResponseError) as err:
            client_for(mock_external).check_access()
        assert err.value.status_code == 302
        assert type(err.value).code == "api.invalid_response"
        assert other.requests == []
    finally:
        other.stop()


@pytest.mark.parametrize(
    "status,code",
    [
        (401, "api.authentication"),
        (403, "api.authorization"),
        (408, "api.timeout"),
        (429, "api.rate_limit"),
        (503, "api.server"),
    ],
)
def test_errors_have_cause_specific_codes(mock_external, status, code):
    mock_external.fail_next = [status, status]  # 401/403 are retried once
    with pytest.raises(Exception) as err:
        client_for(mock_external).check_access()
    assert type(err.value).code == code
    assert err.value.status_code == status
    if status in (401, 403):
        assert isinstance(err.value, ThreatMonAccessError)  # callers catch this
