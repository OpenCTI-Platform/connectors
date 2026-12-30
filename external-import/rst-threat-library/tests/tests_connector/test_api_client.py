import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
import requests
from connectors_sdk import (
    ApiClientError,
    ApiForbiddenError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiServerError,
    ApiUnauthorizedError,
    ProviderApiInvalidResponseError,
)
from pydantic import ValidationError
from rst_threat_library_client.api_client import ThreatLibraryClient
from rst_threat_library_client.models import RstMalware, RstThreatObject

SINCE = datetime(2026, 1, 10, tzinfo=timezone.utc)


def _item(name: str, modified: str) -> dict:
    return {"name": name, "modified": modified}


def _response(body, status: int = 200, raw: str | None = None) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response.headers["Content-Type"] = "application/json"
    response._content = (raw if raw is not None else json.dumps(body)).encode()
    return response


@pytest.fixture
def client() -> ThreatLibraryClient:
    return ThreatLibraryClient(
        base_url="https://api.example.com/v1/",
        api_key="secret-key",
        auth_header="x-api-key",
        timeout=10,
        max_retries=0,
        ssl_verify=True,
        page_size=2,
    )


def _iterate(client: ThreatLibraryClient, responses: list[requests.Response]):
    with patch.object(
        requests.Session, "request", side_effect=responses
    ) as request_mock:
        pages = list(
            client.iter_threat_objects("malware", RstThreatObject, since=SINCE)
        )
    return pages, request_mock


def test_session_carries_auth_header_and_user_agent(client):
    headers = client._session.headers

    assert headers["x-api-key"] == "secret-key"
    assert headers["User-Agent"] == "opencti-connector-rst-threat-library"


def test_custom_auth_header_name():
    client = ThreatLibraryClient(
        base_url="https://api.example.com",
        api_key="k",
        auth_header="Authorization",
        timeout=10,
        max_retries=0,
        ssl_verify=True,
        page_size=10,
    )

    assert client._session.headers["Authorization"] == "k"
    assert "x-api-key" not in client._session.headers


def test_proxy_is_set_and_session_is_reused():
    client = ThreatLibraryClient(
        base_url="https://api.example.com",
        api_key="k",
        auth_header="x-api-key",
        timeout=10,
        max_retries=0,
        ssl_verify=True,
        page_size=10,
        proxy="http://proxy.local:3128",
    )

    session = client._session

    assert session.proxies["https"] == "http://proxy.local:3128"
    assert session.proxies["http"] == "http://proxy.local:3128"
    assert client._session is session


def test_no_proxy_by_default(client):
    assert "https" not in client._session.proxies


def test_offset_follows_the_received_items_until_an_empty_page(client):
    # The API may return fewer items than asked: a short page is not the end.
    pages, request_mock = _iterate(
        client,
        [
            _response(
                {
                    "data": [
                        _item("a", "2026-03-02T00:00:00Z"),
                        _item("b", "2026-03-01T00:00:00Z"),
                    ]
                }
            ),
            _response({"data": [_item("c", "2026-02-01T00:00:00Z")]}),
            _response({"data": []}),
        ],
    )

    assert [[i.name for i in page] for page in pages] == [["a", "b"], ["c"]]
    offsets = [call.kwargs["params"]["offset"] for call in request_mock.call_args_list]
    assert offsets == [0, 2, 3]
    params = request_mock.call_args_list[0].kwargs["params"]
    assert params["limit"] == 2
    assert params["orderBy"] == "modified"
    assert params["orderMode"] == "desc"
    assert request_mock.call_args_list[0].args[1] == (
        "https://api.example.com/v1/threat-objects/malware"
    )


def test_stops_at_the_floor_and_keeps_newer_items(client):
    pages, request_mock = _iterate(
        client,
        [
            _response(
                {
                    "data": [
                        _item("a", "2026-03-02T00:00:00Z"),
                        _item("old", "2025-12-01T00:00:00Z"),
                    ]
                }
            )
        ],
    )

    assert [[i.name for i in page] for page in pages] == [["a"]]
    assert request_mock.call_count == 1


def test_item_exactly_at_the_floor_is_kept(client):
    pages, _ = _iterate(
        client,
        [
            _response({"data": [_item("a", "2026-01-10T00:00:00Z")]}),
            _response({"data": []}),
        ],
    )

    assert [i.name for i in pages[0]] == ["a"]


def test_nothing_is_yielded_when_everything_is_older(client):
    pages, _ = _iterate(
        client, [_response({"data": [_item("old", "2025-01-01T00:00:00Z")]})]
    )

    assert pages == []


def test_empty_page_stops(client):
    pages, request_mock = _iterate(client, [_response({"data": []})])

    assert pages == []
    assert request_mock.call_count == 1


def test_items_are_validated_with_the_given_model(client):
    body = {"data": [{**_item("a", "2026-03-02T00:00:00Z"), "is_family": False}]}
    responses = [_response(body), _response({"data": []})]
    with patch.object(requests.Session, "request", side_effect=responses):
        pages = list(client.iter_threat_objects("malware", RstMalware, since=SINCE))

    assert pages[0][0].is_family is False


@pytest.mark.parametrize(
    "body",
    [
        {"count": 1},
        {"data": [{"modified": "2026-03-02T00:00:00Z"}]},
        {"data": [{"name": "a"}]},
        {"data": [{"name": "a", "modified": "not a date"}]},
    ],
)
def test_invalid_payload_raises_invalid_response_error(client, body):
    with patch.object(requests.Session, "request", return_value=_response(body)):
        with pytest.raises(ProviderApiInvalidResponseError) as exc_info:
            list(client.iter_threat_objects("malware", RstThreatObject, since=SINCE))

    assert isinstance(exc_info.value.__cause__, ValidationError)


@pytest.mark.parametrize(
    "status, error",
    [
        (401, ApiUnauthorizedError),
        (403, ApiForbiddenError),
        (404, ApiNotFoundError),
        (429, ApiRateLimitError),
        (500, ApiServerError),
        (503, ApiServerError),
        (400, ApiClientError),
    ],
)
def test_http_errors_propagate_as_sdk_api_errors(client, status, error):
    with patch.object(
        requests.Session, "request", return_value=_response({}, status=status)
    ):
        with pytest.raises(error):
            list(client.iter_threat_objects("malware", RstThreatObject, since=SINCE))


def test_bad_json_raises_api_client_error(client):
    with patch.object(
        requests.Session, "request", return_value=_response(None, raw="{not json")
    ):
        with pytest.raises(ApiClientError):
            list(client.iter_threat_objects("malware", RstThreatObject, since=SINCE))
