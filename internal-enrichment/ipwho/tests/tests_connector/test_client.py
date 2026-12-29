import traceback
from unittest.mock import MagicMock, patch

import pytest
import requests
from connectors_sdk import (
    ApiClientError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiUnauthorizedError,
)
from ipwho_client import IPWhoClient, IPWhoResponse, IPWhoTransportError
from tests_connector.mock_responses import US_RESPONSE


@pytest.fixture
def client() -> IPWhoClient:
    return IPWhoClient(base_url="https://api.ipwho.org", api_key="test-key")


def fake_response(status_code=200, body=None, headers=None):
    response = MagicMock(status_code=status_code, ok=status_code < 400)
    response.headers = headers or {"Content-Type": "application/json"}
    response.json.return_value = body
    response.text = "body"
    return response


def test_api_key_is_sent_in_the_x_api_key_header(client):
    assert client.session_headers["X-API-Key"] == "test-key"
    assert "Authorization" not in client.session_headers


def test_api_key_is_not_sent_in_the_url(client):
    with patch(
        "requests.Session.request", return_value=fake_response(body=US_RESPONSE)
    ) as request:
        client.get_ip("8.8.8.8")

    args, kwargs = request.call_args
    assert args == ("GET", "https://api.ipwho.org/ip/8.8.8.8")
    assert not kwargs.get("params")
    assert "test-key" not in str(args)
    assert "apiKey" not in str(request.call_args)
    assert client._session.headers["X-API-Key"] == "test-key"


def test_redirects_are_not_followed(client):
    with patch(
        "requests.Session.request", return_value=fake_response(body=US_RESPONSE)
    ) as request:
        client.get_ip("8.8.8.8")

    assert request.call_args.kwargs["allow_redirects"] is False


def test_get_ip_returns_a_validated_response(client):
    with patch(
        "requests.Session.request", return_value=fake_response(body=US_RESPONSE)
    ):
        result = client.get_ip("8.8.8.8")

    assert isinstance(result, IPWhoResponse)
    assert result.success is True
    assert result.data.connection.asn_number == 15169


@pytest.mark.parametrize(
    "status, error",
    [
        (401, ApiUnauthorizedError),
        (404, ApiNotFoundError),
        (429, ApiRateLimitError),
        (500, ApiClientError),
    ],
)
def test_get_ip_raises_typed_errors_for_http_errors(client, status, error):
    reply = fake_response(status_code=status, body={"success": False, "message": "no"})
    with patch("requests.Session.request", return_value=reply):
        with pytest.raises(error) as raised:
            client.get_ip("8.8.8.8")

    assert raised.value.status_code == status


def test_the_client_does_not_retry():
    """A retry would wait for the whole `Retry-After` of a 429, maybe for hours."""
    assert IPWhoClient("https://api.ipwho.org", "k")._max_retries == 0


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_a_redirect_is_an_error_even_with_a_json_body(client, status):
    redirect = fake_response(
        status_code=status,
        body=US_RESPONSE,
        headers={
            "Content-Type": "application/json",
            "Location": "https://example.com/",
        },
    )
    with patch("requests.Session.request", return_value=redirect):
        with pytest.raises(ApiClientError) as raised:
            client.get_ip("8.8.8.8")

    assert raised.value.status_code == status


@pytest.mark.parametrize("body", [None, [], "text", {"data": {}}])
def test_get_ip_refuses_a_body_that_is_not_a_response(client, body):
    with patch("requests.Session.request", return_value=fake_response(body=body)):
        with pytest.raises(ApiClientError) as raised:
            client.get_ip("8.8.8.8")

    assert raised.value.status_code == 200
    assert raised.value.response_body is None


def formatted_chain(error: BaseException) -> str:
    return "".join(traceback.format_exception(error))


def assert_holds_no_content(error: ApiClientError, secret: str) -> None:
    """The error holds the status only: no body, no cause, no context."""
    assert error.response_body is None
    assert error.__cause__ is None
    assert error.__context__ is None
    assert secret not in str(error)
    assert secret not in repr(error.args)
    assert secret not in formatted_chain(error)


@pytest.mark.parametrize(
    "payload",
    [
        {"success": True, "data": "key SECRETBODY"},
        {"success": True, "data": {"ip": 5, "security": {"isThreat": "SECRETBODY"}}},
        {"success": "SECRETBODY"},
    ],
)
def test_an_invalid_response_error_holds_none_of_the_content(client, payload):
    """pydantic keeps the rejected input in `ValidationError.errors()`: it must not leak."""
    with patch("requests.Session.request", return_value=fake_response(body=payload)):
        with pytest.raises(ApiClientError) as raised:
            client.get_ip("8.8.8.8")

    assert_holds_no_content(raised.value, "SECRETBODY")


@pytest.mark.parametrize("status", [400, 401, 403, 404, 429, 500, 503])
def test_an_http_error_holds_the_status_only(client, status):
    reply = fake_response(status_code=status, body={"message": "SECRETBODY"})
    with patch("requests.Session.request", return_value=reply):
        with pytest.raises(ApiClientError) as raised:
            client.get_ip("8.8.8.8")

    assert raised.value.status_code == status
    assert str(status) in str(raised.value)
    assert_holds_no_content(raised.value, "SECRETBODY")


def test_a_malformed_json_error_holds_none_of_the_body(client):
    reply = fake_response()
    reply.json.side_effect = ValueError("SECRETBODY")
    with patch("requests.Session.request", return_value=reply):
        with pytest.raises(ApiClientError) as raised:
            client.get_ip("8.8.8.8")

    assert raised.value.status_code == 200
    assert_holds_no_content(raised.value, "SECRETBODY")


def test_a_rate_limit_error_keeps_its_type_and_retry_after(client):
    reply = fake_response(
        status_code=429,
        body={"message": "SECRETBODY"},
        headers={"Content-Type": "application/json", "Retry-After": "120"},
    )
    with patch("requests.Session.request", return_value=reply):
        with pytest.raises(ApiRateLimitError) as raised:
            client.get_ip("8.8.8.8")

    assert raised.value.retry_after == 120
    assert_holds_no_content(raised.value, "SECRETBODY")


def test_a_success_value_that_is_not_a_boolean_is_refused(client):
    for success in ("true", 1, "yes"):
        reply = fake_response(body={**US_RESPONSE, "success": success})
        with patch("requests.Session.request", return_value=reply):
            with pytest.raises(ApiClientError):
                client.get_ip("8.8.8.8")


@pytest.mark.parametrize(
    "error",
    [
        requests.ConnectionError("CANARY proxy answered <html>CANARY</html>"),
        requests.Timeout("CANARY timed out"),
        requests.exceptions.SSLError("CANARY certificate detail"),
        requests.exceptions.InvalidURL("CANARY"),
    ],
)
def test_a_transport_error_becomes_an_error_with_the_failure_type_only(client, error):
    with patch("requests.Session.request", side_effect=error):
        with pytest.raises(IPWhoTransportError) as raised:
            client.get_ip("8.8.8.8")

    assert raised.value.failure_type == type(error).__name__
    assert str(raised.value) == f"Request failed ({type(error).__name__})"
    assert_holds_no_content(raised.value, "CANARY")
    assert "CANARY" not in formatted_chain(raised.value)
    assert "During handling" not in formatted_chain(raised.value)


def test_a_transport_error_is_an_api_client_error(client):
    with patch("requests.Session.request", side_effect=requests.Timeout("slow")):
        with pytest.raises(ApiClientError):
            client.get_ip("8.8.8.8")
