from unittest.mock import MagicMock

import pytest
import requests
from silentpush_client import SilentpushClient

BASE_URL = "https://api.example.com/api/v1/"


def make_response(json_data=None, status_code=200, http_error=False):
    """Build a fake `requests.Response`."""
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = json_data
    if http_error:
        response.raise_for_status.side_effect = requests.HTTPError("boom")
    return response


@pytest.fixture
def client() -> SilentpushClient:
    client = SilentpushClient(
        MagicMock(), base_url=BASE_URL, api_key="test-api-key", verify=True
    )
    client.session = MagicMock()  # no real HTTP call
    return client


def test_client_sets_auth_and_user_agent_headers():
    client = SilentpushClient(
        MagicMock(), base_url=BASE_URL, api_key="test-api-key", verify=False
    )

    assert client.session.headers["x-api-key"] == "test-api-key"
    assert client.session.headers["User-Agent"] == "OpenCTI"
    assert client.verify is False


# --- ping ------------------------------------------------------------------


def test_ping_returns_true_on_200(client):
    client.session.get.return_value = make_response({"email": "x"})

    assert client.ping() is True
    client.session.get.assert_called_once_with(
        f"{BASE_URL}me/", verify=True, timeout=(10, 30)
    )


def test_ping_returns_false_on_other_success_code(client):
    client.session.get.return_value = make_response({}, status_code=204)

    assert client.ping() is False


@pytest.mark.parametrize(
    "outcome",
    [
        make_response(status_code=401, http_error=True),
        requests.ConnectionError("unreachable"),
    ],
)
def test_ping_returns_false_on_error(client, outcome):
    if isinstance(outcome, Exception):
        client.session.get.side_effect = outcome
    else:
        client.session.get.return_value = outcome

    assert client.ping() is False


# --- _request_data ---------------------------------------------------------


def test_request_data_uses_get_without_payload(client):
    client.session.request.return_value = make_response({"ok": 1})

    assert client._request_data(f"{BASE_URL}x/") == {"ok": 1}
    method, url = client.session.request.call_args.args
    assert (method, url) == ("GET", f"{BASE_URL}x/")
    assert client.session.request.call_args.kwargs["timeout"] == (10, 60)


def test_request_data_uses_post_with_payload(client):
    client.session.request.return_value = make_response({"ok": 1})

    client._request_data(f"{BASE_URL}x/", payload={"query": "q"})

    assert client.session.request.call_args.args[0] == "POST"
    assert client.session.request.call_args.kwargs["json"] == {"query": "q"}


@pytest.mark.parametrize(
    "outcome",
    [
        make_response(status_code=500, http_error=True),
        requests.Timeout("too slow"),
    ],
)
def test_request_data_returns_none_and_logs_on_error(client, outcome):
    if isinstance(outcome, Exception):
        client.session.request.side_effect = outcome
    else:
        client.session.request.return_value = outcome

    assert client._request_data(f"{BASE_URL}x/") is None
    client.helper.connector_logger.error.assert_called_once()


# --- endpoints -------------------------------------------------------------


def test_get_enrichment_data_builds_url(client):
    client.session.request.return_value = make_response({"ip2asn": []})

    assert client.get_enrichment_data("ipv4", "192.0.2.10") == {"ip2asn": []}
    assert (
        client.session.request.call_args.args[1] == f"{BASE_URL}enrich/ipv4/192.0.2.10/"
    )


def test_get_diversity_data_builds_url(client):
    client.session.request.return_value = make_response({"records": []})

    client.get_diversity_data("example.com")

    assert (
        client.session.request.call_args.args[1]
        == f"{BASE_URL}enrich/domain/example.com/ip-diversity/"
    )


# --- jobs and webscan ------------------------------------------------------


@pytest.mark.parametrize(
    "data, expected",
    [
        ({"job_id": "abcde123-12ab-34cd-56ef-123456abcdef"}, True),
        ({"job_id": ""}, False),
        ({"job_id": 123}, False),
        ({"job_id": "abc", "data": []}, False),
        (None, False),
        ([], False),
    ],
)
def test_is_job_response(client, data, expected):
    assert client.is_job_response(data) is expected


def test_retry_job_returns_records_when_ready(client, monkeypatch):
    sleep = MagicMock()
    monkeypatch.setattr("silentpush_client.api_client.time.sleep", sleep)
    client._request_data = MagicMock(side_effect=[None, {"records": [{"a": 1}]}])

    assert client.retry_job("job-1") == [{"a": 1}]
    assert client._request_data.call_count == 2
    assert client._request_data.call_args.args[0] == f"{BASE_URL}job/job-1/?max_wait=6"
    sleep.assert_called_once_with(3)


def test_retry_job_gives_up_after_10_attempts(client, monkeypatch):
    sleep = MagicMock()
    monkeypatch.setattr("silentpush_client.api_client.time.sleep", sleep)
    client._request_data = MagicMock(return_value={"records": []})

    assert client.retry_job("job-1") == []
    assert client._request_data.call_count == 10
    assert sleep.call_count == 9  # no sleep after the last attempt


def test_get_webscan_sends_spql_query(client):
    client._request_data = MagicMock(
        return_value={"data": [{"n": i} for i in range(10)]}
    )

    records = client.get_webscan("192.0.2.10", _type="ip")

    assert records == [{"n": i} for i in range(7)]  # capped to 7 records
    url = client._request_data.call_args.args[0]
    payload = client._request_data.call_args.kwargs["payload"]
    assert url == f"{BASE_URL}spql-search/?max_wait=30"
    assert payload["query"] == 'ip="192.0.2.10" AND datasource=["webscan"]'


def test_get_webscan_returns_empty_list_on_failure(client):
    client._request_data = MagicMock(return_value=None)

    assert client.get_webscan("example.com") == []
    client.helper.connector_logger.warning.assert_called_once()


def test_get_webscan_waits_for_job(client):
    client._request_data = MagicMock(return_value={"job_id": "job-1"})
    client.retry_job = MagicMock(return_value=[{"from": "job"}])

    assert client.get_webscan("example.com") == [{"from": "job"}]
    client.retry_job.assert_called_once_with("job-1")
