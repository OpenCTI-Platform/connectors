from datetime import datetime, timedelta, timezone

import pytest
import requests
from conftest import load_fixture
from connectors_sdk import ApiClientError
from connectors_sdk.client.exceptions import ApiRateLimitError, ApiServerError
from cyble_client import (
    CybleIocClient,
    InvalidResponseError,
    IocFilters,
    to_api_datetime,
)

SINCE = datetime(2026, 12, 2, 12, tzinfo=timezone.utc)
UNTIL = SINCE + timedelta(hours=1)


class _Logger:
    def info(self, *args, **kwargs):
        return None

    def warning(self, *args, **kwargs):
        return None


def _client(responses, sleeps=None):
    client = CybleIocClient(
        base_url="https://api.cyble.ai/",
        api_token="test",
        logger=_Logger(),
        sleep=(sleeps.append if sleeps is not None else lambda _: None),
    )
    calls = []

    def fake_post(path, json=None):
        calls.append((path, json))
        response = responses[len(calls) - 1]
        if isinstance(response, Exception):
            raise response
        return response

    client._post = fake_post
    return client, calls


def test_to_api_datetime_uses_seconds_and_z():
    value = datetime(2026, 12, 2, 12, 30, 5, 123456, tzinfo=timezone.utc)
    assert to_api_datetime(value) == "2026-12-02T12:30:05Z"


def test_filters_body_sends_only_set_optional_filters():
    body = IocFilters(
        ioc_types=["Domain", "IPv4"], min_risk_score=70, max_risk_score=100
    ).to_body()
    assert body == {"iocType": "Domain,IPv4", "riskRating": {"gte": "70", "lte": "100"}}


def test_filters_body_with_every_filter():
    body = IocFilters(
        ioc_types=["Domain"],
        min_risk_score=80,
        max_risk_score=90,
        confidence_ratings=["High"],
        regions=["Asia & Pacific (APAC)", "Europe & UK"],
        industries=["BFSI", "Automotive"],
        country_codes=["AF", "IN", "NP"],
        threat_actors=["Example Actor"],
        malware=["Example Stealer"],
        behaviour_tags=["Malicious"],
    ).to_body()
    assert body["confidentRating"] == "High"
    assert body["regions"] == "Asia & Pacific (APAC), Europe & UK"
    assert body["industries"] == "BFSI, Automotive"
    assert body["countryCodes"] == "AF, IN, NP"
    assert body["threat_actors"] == "Example Actor"
    assert body["threat_malwares"] == "Example Stealer"
    assert body["behaviour_tags"] == "Malicious"


def test_iter_iocs_follows_pagination_next():
    first = load_fixture("iocs_page_sample.json")
    last = load_fixture("iocs_page_all_types.json")
    client, calls = _client([first, last])
    filters = IocFilters(ioc_types=["Domain"], min_risk_score=70, max_risk_score=100)

    pages = list(client.iter_iocs(filters=filters, since=SINCE, until=UNTIL))

    assert [len(p) for p in pages] == [2, 11]
    assert [body["page"] for _, body in calls] == [1, 2]
    path, body = calls[0]
    assert path == "/engine/api/v4/y/iocs"
    assert body["startDate"] == "2026-12-02T12:00:00Z"
    assert body["endDate"] == "2026-12-02T13:00:00Z"
    assert body["dateFilterBy"] == "last_seen"
    assert body["limit"] == 100
    assert body["countOnly"] is False
    assert body["iocType"] == "Domain"


def test_iter_iocs_stops_on_empty_page_even_if_next():
    client, calls = _client(
        [{"success": True, "data": {"iocs": [], "pagination": {"next": True}}}]
    )
    filters = IocFilters(ioc_types=["Domain"], min_risk_score=70, max_risk_score=100)
    assert list(client.iter_iocs(filters=filters, since=SINCE, until=UNTIL)) == []
    assert len(calls) == 1


@pytest.mark.parametrize(
    "response",
    [
        pytest.param(None, id="not_a_dict"),
        pytest.param({"success": False, "data": {}}, id="success_false"),
        pytest.param({"success": True}, id="no_data"),
        pytest.param({"success": True, "data": {"iocs": "x"}}, id="iocs_not_list"),
        pytest.param({"success": True, "data": {}}, id="iocs_missing"),
        pytest.param({"success": True, "data": {"iocs": None}}, id="iocs_null"),
    ],
)
def test_iter_iocs_raises_on_bad_response(response):
    client, _ = _client([response])
    filters = IocFilters(ioc_types=["Domain"], min_risk_score=70, max_risk_score=100)
    with pytest.raises(InvalidResponseError):
        list(client.iter_iocs(filters=filters, since=SINCE, until=UNTIL))


def test_post_is_retried_on_server_errors_and_rate_limits():
    ok = load_fixture("iocs_page_all_types.json")
    sleeps = []
    client, calls = _client(
        [
            ApiServerError("502"),
            ApiRateLimitError("429", retry_after=10),
            requests.ConnectionError("reset"),
            ok,
        ],
        sleeps,
    )
    filters = IocFilters(ioc_types=["Domain"], min_risk_score=70, max_risk_score=100)

    pages = list(client.iter_iocs(filters=filters, since=SINCE, until=UNTIL))

    assert [len(p) for p in pages] == [11]
    assert len(calls) == 4
    assert sleeps == [2.0, 10.0, 8.0]


def test_post_gives_up_after_max_attempts():
    client, calls = _client([ApiServerError("502")] * 5)
    filters = IocFilters(ioc_types=["Domain"], min_risk_score=70, max_risk_score=100)
    with pytest.raises(ApiServerError):
        list(client.iter_iocs(filters=filters, since=SINCE, until=UNTIL))
    assert len(calls) == 5


def test_network_error_becomes_api_error_after_max_attempts():
    client, _ = _client([requests.Timeout("slow")] * 5)
    filters = IocFilters(ioc_types=["Domain"], min_risk_score=70, max_risk_score=100)
    with pytest.raises(ApiClientError, match="Network error"):
        list(client.iter_iocs(filters=filters, since=SINCE, until=UNTIL))


def test_other_client_errors_are_not_retried():
    client, calls = _client([ApiClientError("400")])
    filters = IocFilters(ioc_types=["Domain"], min_risk_score=70, max_risk_score=100)
    with pytest.raises(ApiClientError):
        list(client.iter_iocs(filters=filters, since=SINCE, until=UNTIL))
    assert len(calls) == 1
