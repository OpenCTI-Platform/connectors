"""Tests of `NvdClient`."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

import pytest
import requests
from connectors_sdk import ApiNotFoundError
from nvd_client import Cpe, NvdClient

BASE_URL = "https://nvd.example/rest/json"
CPE = Cpe.parse("cpe:2.3:a:apache:http_server:2.4.49")


def build_response(status_code=200, headers=None, **body) -> MagicMock:
    response = MagicMock(spec=requests.Response)
    response.status_code = status_code
    response.ok = status_code < 400
    response.headers = {"Content-Type": "application/json", **(headers or {})}
    response.json.return_value = body
    return response


def cve_item(cve_id: str) -> dict:
    return {"cve": {"id": cve_id, "published": "2024-01-02T03:04:05.678"}}


def test_get_cves_by_version_should_send_flags_and_read_all_the_pages():
    client = NvdClient(BASE_URL)
    pages = [
        build_response(totalResults=3, vulnerabilities=[cve_item("A"), cve_item("B")]),
        build_response(totalResults=3, vulnerabilities=[cve_item("C")]),
    ]
    with patch.object(requests.Session, "request", side_effect=pages) as request:
        cves = client.get_cves_by_version(CPE)

    assert [cve.id for cve in cves] == ["A", "B", "C"]
    assert cves[0].published.utcoffset().total_seconds() == 0
    url = (
        f"{BASE_URL}/cves/2.0?cpeName=cpe:2.3:a:apache:http_server:2.4.49"
        ":*:*:*:*:*:*:*&isVulnerable&noRejected&startIndex="
    )
    assert [call.args[1] for call in request.call_args_list] == [f"{url}0", f"{url}2"]


def test_other_queries():
    client = NvdClient(BASE_URL)
    page = build_response(totalResults=0, vulnerabilities=[], products=[])
    with patch.object(requests.Session, "request", return_value=page) as request:
        client.get_cves_by_product(CPE.product)
        client.get_cpes("cpe:2.3:a:apache:http_server")
        client.search_cpes("c++ & co")

    assert [call.args[1].removeprefix(BASE_URL) for call in request.call_args_list] == [
        "/cves/2.0?virtualMatchString=cpe:2.3:a:apache:http_server"
        "&noRejected&startIndex=0",
        "/cpes/2.0?cpeMatchString=cpe:2.3:a:apache:http_server&startIndex=0",
        "/cpes/2.0?keywordSearch=c%2B%2B%20%26%20co&startIndex=0",
    ]


@pytest.mark.parametrize("by_version", [True, False])
def test_a_period_should_send_both_dates_with_their_time_zone(by_version):
    client = NvdClient(BASE_URL)
    now = datetime.now(timezone.utc)
    since = (now - timedelta(days=30)).replace(microsecond=0)
    page = build_response(totalResults=0, vulnerabilities=[])
    with patch.object(requests.Session, "request", return_value=page) as request:
        if by_version:
            client.get_cves_by_version(CPE, since)
        else:
            client.get_cves_by_product(CPE.product, since)

    url = request.call_args.args[1]
    # An unescaped `+` would be read as a space
    assert f"lastModStartDate={since:%Y-%m-%dT%H:%M:%S}.000%2B00:00&" in url
    end = datetime.fromisoformat(parse_qs(urlparse(url).query)["lastModEndDate"][0])
    assert abs(datetime.now(timezone.utc) - end) < timedelta(minutes=1)


def test_the_period_should_never_exceed_the_limit_of_nvd():
    client = NvdClient(BASE_URL)
    page = build_response(totalResults=0, vulnerabilities=[])
    since = datetime.now(timezone.utc) - timedelta(days=120, minutes=5)
    with patch.object(requests.Session, "request", return_value=page) as request:
        client.get_cves_by_version(CPE, since)

    query = parse_qs(urlparse(request.call_args.args[1]).query)
    start, end = (
        datetime.fromisoformat(query[name][0])
        for name in ("lastModStartDate", "lastModEndDate")
    )
    assert end - start == timedelta(days=120)


def test_an_invalid_record_should_be_skipped():
    client = NvdClient(BASE_URL)
    page = build_response(
        totalResults=2, vulnerabilities=[{"cve": {"id": "A"}}, cve_item("B")]
    )
    with patch.object(requests.Session, "request", return_value=page):
        assert [cve.id for cve in client.get_cves_by_version(CPE)] == ["B"]


def test_a_refused_request_should_log_the_nvd_message_and_raise():
    client = NvdClient(BASE_URL, api_key="secret")
    page = build_response(404, headers={"message": "Invalid apiKey."})
    with (
        patch.object(requests.Session, "request", return_value=page),
        patch.object(NvdClient, "logger") as logger,
        pytest.raises(ApiNotFoundError),
    ):
        client.get_cves_by_version(CPE)
    assert logger.warning.call_args.kwargs["meta"]["nvd_message"] == "Invalid apiKey."


def test_the_api_key_should_be_optional():
    assert NvdClient(BASE_URL).session_headers == {}
    assert NvdClient(BASE_URL, api_key="key").session_headers == {"apiKey": "key"}
