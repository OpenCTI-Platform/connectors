"""The ThreatMon status client against the mock."""

from __future__ import annotations

import pytest
from conftest import ALARM_CODE, TEST_KEY
from connectors_sdk import ApiClientError
from threatmon_client import (
    ThreatMonAccessError,
    ThreatMonConnectionError,
    ThreatMonStatusClient,
)
from threatmon_client.status_client import SlidingWindowThrottle


def client(mock, **kwargs):
    c = ThreatMonStatusClient(mock.url, TEST_KEY, sleep=lambda _s: None, **kwargs)
    c._throttle._sleep = lambda _s: None
    return c


def test_updated_skipped_and_not_found(mock_status):
    c = client(mock_status)
    assert c.set_status(ALARM_CODE, "Resolved", "r").updated == [ALARM_CODE]
    assert c.set_status(ALARM_CODE, "Resolved", "r").skipped == [ALARM_CODE]
    assert c.set_status(42, "Resolved", "r").not_found == [42]


def test_empty_200_from_an_older_server_counts_as_updated(mock_status):
    mock_status.empty_ok = True
    assert client(mock_status).set_status(ALARM_CODE, "Ignore", "r").updated == [
        ALARM_CODE
    ]


def test_base_url_with_v1_is_accepted(mock_status):
    c = ThreatMonStatusClient(mock_status.url + "/v1/", TEST_KEY, sleep=lambda _s: None)
    assert c.set_status(ALARM_CODE, "Resolved", "r").updated == [ALARM_CODE]


def test_rejected_status_is_a_client_error_with_the_message(mock_status):
    with pytest.raises(ApiClientError) as err:
        client(mock_status).set_status(ALARM_CODE, "Waiting For Approval", "r")
    assert err.value.status_code == 400
    assert "Allowed" in str(err.value)
    assert len(mock_status.requests) == 1


def test_wrong_key_and_unknown_customer(mock_status):
    with pytest.raises(ThreatMonAccessError):
        ThreatMonStatusClient(mock_status.url, "bad", sleep=lambda _s: None).set_status(
            ALARM_CODE, "Resolved", "r"
        )
    with pytest.raises(ThreatMonAccessError) as err:
        client(mock_status, customer_name="Nope").set_status(
            ALARM_CODE, "Resolved", "r"
        )
    assert "THREATMON_WRITEBACK_CUSTOMER_NAME" in str(err.value)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_busy_or_failing_server_is_a_connection_error(mock_status, status):
    mock_status.fail_next = [status]
    with pytest.raises(ThreatMonConnectionError):
        client(mock_status).set_status(ALARM_CODE, "Resolved", "r")
    assert len(mock_status.requests) == 1  # one try: the queue retries later


def test_dropped_connection_is_a_connection_error(mock_status):
    mock_status.drop_next = 1
    with pytest.raises(ThreatMonConnectionError):
        client(mock_status).set_status(ALARM_CODE, "Resolved", "r")


def test_unreachable_server():
    c = ThreatMonStatusClient("http://127.0.0.1:9/api", TEST_KEY, sleep=lambda _s: None)
    with pytest.raises(ThreatMonConnectionError):
        c.set_status(1, "Resolved", "r")


def test_redirect_is_not_followed(mock_status):
    mock_status.fail_next = [302]
    with pytest.raises(ApiClientError) as err:
        client(mock_status).set_status(ALARM_CODE, "Resolved", "r")
    assert err.value.status_code == 302
    assert len(mock_status.requests) == 1


def test_sliding_window_throttle():
    now = [0.0]
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        now[0] += seconds

    throttle = SlidingWindowThrottle(2, 10.0, clock=lambda: now[0], sleep=sleep)
    throttle.wait()
    now[0] = 9.0
    throttle.wait()
    throttle.wait()  # must wait until the first call is 10 s old
    assert now[0] >= 10.0
    assert len(waits) == 1
