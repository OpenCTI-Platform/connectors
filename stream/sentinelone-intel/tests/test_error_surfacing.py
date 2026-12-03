"""Tests for issue #8750.

A failed push to SentinelOne must reach the connector runner so that the
failure is shown in OpenCTI, instead of being logged and turned into a
``False`` return value.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import requests
from sentinelone_connector.connector import SentinelOneIntelConnector
from sentinelone_services.client import SentinelOneClient

INDICATOR = {
    "id": "indicator--11111111-1111-4111-8111-111111111111",
    "type": "indicator",
    "pattern_type": "stix",
    "pattern": "[ipv4-addr:value = '198.51.100.42']",
}


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.get_attribute_in_extension.return_value = None
    return helper


@pytest.fixture
def sleeps(monkeypatch):
    # The client sleeps between retries: never wait in tests, record the delays.
    delays = []
    monkeypatch.setattr("sentinelone_services.client.time.sleep", delays.append)
    return delays


@pytest.fixture
def client(helper, sleeps):
    config = MagicMock()
    config.sentinelone_intel.api_url = "https://s1.example.com"
    config.sentinelone_intel.account_id = None
    config.sentinelone_intel.group_id = None
    config.sentinelone_intel.site_id = None
    client = SentinelOneClient(config, helper)
    client.session = MagicMock()
    return client


def make_response(status_code):
    response = requests.Response()
    response.status_code = status_code
    response.reason = "Upstream said no"
    response.url = "https://s1.example.com/web/api/v2.1/threat-intelligence/iocs/stix"
    return response


def test_create_indicator_raises_when_the_request_fails(client):
    client.session.post.side_effect = requests.ConnectionError("connection refused")

    with pytest.raises(requests.ConnectionError, match="connection refused"):
        client.create_indicator(dict(INDICATOR))


def test_create_indicator_raises_on_an_http_error_status(client):
    client.session.post.return_value = make_response(401)

    with pytest.raises(requests.HTTPError, match="401"):
        client.create_indicator(dict(INDICATOR))
    assert client.session.post.call_count == 1


def test_create_indicator_raises_when_rate_limit_retries_are_exhausted(client):
    client.session.post.return_value = make_response(429)

    with pytest.raises(requests.HTTPError, match="429"):
        client.create_indicator(dict(INDICATOR))
    assert client.session.post.call_count == 3


def test_create_indicator_raises_on_a_forbidden_status(client):
    client.session.post.return_value = make_response(403)

    with pytest.raises(requests.HTTPError, match="403"):
        client.create_indicator(dict(INDICATOR))


@pytest.mark.parametrize("status_code", [500, 502, 503])
def test_create_indicator_raises_on_a_server_error_status(client, status_code):
    client.session.post.return_value = make_response(status_code)

    with pytest.raises(requests.HTTPError, match=str(status_code)):
        client.create_indicator(dict(INDICATOR))


@pytest.mark.parametrize("status_code", [400, 404, 405, 407])
def test_create_indicator_raises_on_a_status_caused_by_the_configuration(
    client, status_code
):
    client.session.post.return_value = make_response(status_code)

    with pytest.raises(requests.HTTPError, match=str(status_code)):
        client.create_indicator(dict(INDICATOR))
    assert client.session.post.call_count == 1


@pytest.mark.parametrize("status_code", [413, 422])
def test_create_indicator_skips_an_indicator_rejected_by_the_api(
    client, helper, status_code
):
    client.session.post.return_value = make_response(status_code)

    assert client.create_indicator(dict(INDICATOR)) is False
    helper.connector_logger.warning.assert_called()


@pytest.mark.parametrize("status_code", [408, 500, 503])
def test_create_indicator_retries_a_transient_status_before_raising(
    client, sleeps, status_code
):
    client.session.post.return_value = make_response(status_code)

    with pytest.raises(requests.HTTPError, match=str(status_code)):
        client.create_indicator(dict(INDICATOR))
    assert client.session.post.call_count == 3
    assert sleeps == [5, 10]


@pytest.mark.parametrize("error", [requests.ConnectionError, requests.Timeout])
def test_create_indicator_retries_a_network_error_before_raising(client, sleeps, error):
    client.session.post.side_effect = error("network down")

    with pytest.raises(error, match="network down"):
        client.create_indicator(dict(INDICATOR))
    assert client.session.post.call_count == 3
    assert sleeps == [5, 10]


def test_create_indicator_succeeds_when_a_retry_recovers(client, sleeps):
    client.session.post.side_effect = [make_response(503), make_response(200)]

    assert client.create_indicator(dict(INDICATOR)) is True
    assert client.session.post.call_count == 2
    assert sleeps[0] == 5


def test_create_indicator_does_not_retry_an_indicator_rejected_by_the_api(client):
    client.session.post.return_value = make_response(422)

    assert client.create_indicator(dict(INDICATOR)) is False
    assert client.session.post.call_count == 1


def test_create_indicator_logs_a_rejected_indicator_with_a_static_message(
    client, helper
):
    client.session.post.return_value = make_response(422)

    client.create_indicator(dict(INDICATOR))

    helper.connector_logger.warning.assert_called_once_with(
        "[API] Request failed",
        meta={
            "error": "422 Client Error: Upstream said no for url: "
            "https://s1.example.com/web/api/v2.1/threat-intelligence/iocs/stix"
        },
    )


def test_create_indicator_logs_a_status_retry_with_a_static_message(client, helper):
    client.session.post.side_effect = [make_response(503), make_response(200)]

    client.create_indicator(dict(INDICATOR))

    helper.connector_logger.debug.assert_any_call(
        "[API] Transient status, retrying", meta={"status_code": 503, "delay": 5}
    )


def test_create_indicator_logs_a_network_retry_with_a_static_message(client, helper):
    client.session.post.side_effect = [
        requests.Timeout("timed out"),
        make_response(200),
    ]

    client.create_indicator(dict(INDICATOR))

    helper.connector_logger.debug.assert_any_call(
        "[API] Network error, retrying", meta={"error": "timed out", "delay": 5}
    )


def test_create_indicator_returns_true_on_success(client):
    client.session.post.return_value = make_response(200)

    assert client.create_indicator(dict(INDICATOR)) is True


def test_create_indicator_skips_an_unsupported_pattern_without_raising(client):
    indicator = dict(INDICATOR, pattern="[email-addr:value = 'a@example.com']")

    assert client.create_indicator(indicator) is False
    client.session.post.assert_not_called()


def test_process_message_keeps_the_cause_of_an_unreadable_message(helper):
    connector = SentinelOneIntelConnector(MagicMock(), helper)
    message = SimpleNamespace(event="create", data="not json")

    with pytest.raises(ValueError, match="Cannot process the message") as raised:
        connector.process_message(message)

    assert isinstance(raised.value.__cause__, json.JSONDecodeError)
