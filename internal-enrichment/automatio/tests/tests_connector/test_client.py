import traceback

import pytest
import requests
from automatio_client import (
    AutomatioClient,
    AutomatioTransportError,
    AutomatioUnreadablePageError,
)
from automatio_client.api_client import MAX_PICTURE_BYTES
from connectors_sdk import ApiClientError, ApiRateLimitError, ApiUnauthorizedError
from tests_connector.fake_api import PICTURE_URL, PNG, page, reply, screenshot

KEY = "CANARY-KEY"


@pytest.fixture
def client() -> AutomatioClient:
    return AutomatioClient(base_url="https://automatio.test/", api_key=KEY)


def test_read_page(client, api):
    result = client.read_page("https://example.com")

    assert (result.title, result.content) == ("Example Domain", "Some text.")
    method, url, body, headers = api.calls[0]
    assert (method, url) == (
        "POST",
        "https://automatio.test/api/v1/tools/web_read_url",
    )
    assert body == {"url": "https://example.com"}
    assert headers["Authorization"] == f"Bearer {KEY}"


def test_take_screenshot(client, api):
    assert client.take_screenshot("https://example.com") == PNG
    assert api.urls == [
        "https://automatio.test/api/v1/tools/web_screenshot",
        PICTURE_URL,
    ]
    assert api.calls[0][2] == {
        "url": "https://example.com",
        "device": "desktop",
        "fullPage": False,
    }


def test_the_key_is_not_sent_to_the_picture_storage(client, api):
    client.take_screenshot("https://example.com")

    assert KEY in str(api.calls[0])
    assert KEY not in str(api.calls[1])


def test_redirects_are_never_followed(client, api):
    client.read_page("https://example.com")
    client.take_screenshot("https://example.com")

    assert len(api.options) == 3
    assert all(options["allow_redirects"] is False for options in api.options)


def test_nothing_is_retried(client):
    adapter = client._session.get_adapter("https://automatio.test")

    assert adapter.max_retries.total == 0


@pytest.mark.parametrize(
    "status, error",
    [
        (302, ApiClientError),
        (400, AutomatioUnreadablePageError),
        (401, ApiUnauthorizedError),
        (402, ApiClientError),
        (429, ApiRateLimitError),
        (500, ApiClientError),
    ],
)
def test_an_http_error_holds_the_status_only(client, api, status, error):
    api.read = reply(status, {"error": f"CANARY body {KEY}"})

    with pytest.raises(error) as raised:
        client.read_page("https://example.com")

    printed = "".join(traceback.format_exception(raised.value))
    assert raised.value.status_code == status
    assert raised.value.response_body is None
    assert str(status) in str(raised.value)
    assert "CANARY" not in printed


@pytest.mark.parametrize(
    "failure",
    [
        requests.ConnectionError("CANARY"),
        requests.Timeout("CANARY"),
        ValueError("CANARY"),
    ],
)
def test_a_transport_error_holds_its_type_only(client, api, failure):
    api.read = failure

    with pytest.raises(AutomatioTransportError) as raised:
        client.read_page("https://example.com")

    assert type(failure).__name__ in str(raised.value)
    assert "CANARY" not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize(
    "answer",
    [
        reply(body={"success": True}),
        reply(body=["CANARY"]),
        reply(body={"data": None}),
        page(content=None),
        page(content={"CANARY": 1}),
        reply(body="CANARY"),
    ],
)
def test_an_unexpected_answer_is_an_error_without_the_answer(client, api, answer):
    api.read = answer

    with pytest.raises(ApiClientError) as raised:
        client.read_page("https://example.com")

    assert "Unexpected response format" in str(raised.value)
    assert "CANARY" not in "".join(traceback.format_exception(raised.value))


def test_malformed_json_is_an_error_without_the_answer(client, api):
    api.read = reply(content=b"{CANARY")
    api.read.headers["Content-Type"] = "application/json"

    with pytest.raises(ApiClientError) as raised:
        client.read_page("https://example.com")

    assert "CANARY" not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize(
    "storage, reason",
    [
        (reply(404, content=b"CANARY"), "HTTP 404"),
        (reply(302, content=b""), "HTTP 302"),
        (reply(content=b"<html>CANARY"), "not a PNG picture"),
        (reply(content=b""), "not a PNG picture"),
        (reply(content=PNG + b"0" * MAX_PICTURE_BYTES), "too large"),
        (requests.ConnectionError("CANARY"), "ConnectionError"),
    ],
)
def test_a_picture_that_cannot_be_used_is_an_error(client, api, storage, reason):
    api.storage = storage

    with pytest.raises(ApiClientError) as raised:
        client.take_screenshot("https://example.com")

    assert reason in str(raised.value)
    assert "CANARY" not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize("url", ["http://storage.test/1.png", "file:///etc/passwd", ""])
def test_a_picture_address_that_is_not_https_is_not_fetched(client, api, url):
    api.picture = screenshot(url)

    with pytest.raises(ApiClientError):
        client.take_screenshot("https://example.com")

    assert len(api.calls) == 1
