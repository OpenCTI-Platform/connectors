import gzip
import json
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from connectors_sdk import (
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
)
from csis_client import CSISAuthError, CSISClient
from csis_client.api_client import TOKEN_URL


def _token_response(**payload) -> MagicMock:
    return MagicMock(
        ok=True,
        json=MagicMock(return_value={"access_token": "test-token", **payload}),
    )


def _feed_response(
    payload: bytes = b"", status_code: int = 200, url: str = "", text: str = ""
) -> MagicMock:
    return MagicMock(
        content=gzip.compress(payload),
        status_code=status_code,
        url=url,
        text=text,
        is_redirect=False,
        is_permanent_redirect=False,
    )


class FakeSession:
    """Answers POST with `token` and each GET with the next of `feed` (last repeats)."""

    def __init__(self) -> None:
        self.token: Any = _token_response(expires_in=299)
        self.feed: list[Any] = [_feed_response()]
        self.calls: list[tuple[str, str, dict]] = []

    def request(self, method: str, url: str, **kwargs) -> Any:
        self.calls.append((method, url, kwargs))
        response = self.token if method == "POST" else self._next_feed()
        if isinstance(response, Exception):
            raise response
        return response

    def _next_feed(self) -> Any:
        return self.feed.pop(0) if len(self.feed) > 1 else self.feed[0]

    def calls_for(self, method: str) -> list[tuple[str, str, dict]]:
        return [call for call in self.calls if call[0] == method]


@pytest.fixture
def session() -> FakeSession:
    return FakeSession()


@pytest.fixture
def client(session) -> CSISClient:
    client = CSISClient(client_id="id", client_secret="secret")
    client.session = session
    return client


def test_fetch_feed_returns_non_empty_ndjson_lines(client, session) -> None:
    lines = [json.dumps({"kind": "domain", "value": "evil.example.com"}), "{bad"]
    payload = "\n".join(lines) + "\n\n  \n"
    session.feed = [_feed_response(payload.encode())]

    assert client.fetch_feed("essential") == lines
    [(_, token_url, _)] = session.calls_for("POST")
    [(_, _, feed_kwargs)] = session.calls_for("GET")
    assert token_url == TOKEN_URL
    assert feed_kwargs["headers"]["Authorization"] == "Bearer test-token"
    assert feed_kwargs["timeout"] == 60


def test_fetch_feed_follows_redirect_without_auth_header(client, session) -> None:
    redirect = MagicMock(is_redirect=True, headers={"Location": "https://gcs/signed"})
    session.feed = [redirect, _feed_response(b'{"kind": "ip"}')]

    assert client.fetch_feed("essential") == ['{"kind": "ip"}']
    (_, _, first), (_, second_url, second) = session.calls_for("GET")
    assert first["allow_redirects"] is False
    assert second_url == "https://gcs/signed"
    assert "headers" not in second


def test_http_status_maps_to_sdk_error_without_signed_query(client, session) -> None:
    session.feed = [
        _feed_response(
            status_code=403,
            url="https://storage.googleapis.com/b/feed.gz?X-Goog-Signature=abc",
            text="<Error>SecurityPolicyViolated</Error>",
        )
    ]

    with pytest.raises(ProviderApiAuthorizationError) as err:
        client.fetch_feed("essential")

    assert "SecurityPolicyViolated" in str(err.value)
    assert "X-Goog-Signature" not in str(err.value)


def test_server_error_maps_to_sdk_error(client, session) -> None:
    session.feed = [_feed_response(status_code=503, url="https://api.csis.com/f")]

    with pytest.raises(ProviderApiServerError):
        client.fetch_feed("essential")


def test_timeout_maps_to_sdk_error(client, session) -> None:
    session.feed = [requests.Timeout("read timed out")]

    with pytest.raises(ProviderApiTimeoutError):
        client.fetch_feed("essential")


def test_transport_error_hides_the_signed_url(client, session) -> None:
    redirect = MagicMock(
        is_redirect=True,
        headers={"Location": "https://gcs/feed.gz?X-Goog-Signature=abc"},
    )
    session.feed = [
        redirect,
        requests.ConnectionError("Max retries: /feed.gz?X-Goog-Signature=abc"),
    ]

    with pytest.raises(ProviderApiConnectionError) as err:
        client.fetch_feed("essential")

    assert "X-Goog-Signature" not in str(err.value)
    assert "https://gcs/feed.gz" in str(err.value)
    assert err.value.__cause__ is None and err.value.__suppress_context__


@pytest.mark.parametrize(
    "content",
    [
        b"not gzip",
        gzip.compress(b'{"kind": "ip"}\n' * 100)[:30],  # truncated stream
        gzip.compress(b"x" * 100)[:10] + b"\xff" * 30,  # damaged deflate data
        gzip.compress(b"\xff\xfe"),  # not UTF-8
    ],
)
def test_undecodable_feed_is_an_invalid_response(client, session, content) -> None:
    response = _feed_response()
    response.content = content
    session.feed = [response]

    with pytest.raises(ProviderApiInvalidResponseError):
        client.fetch_feed("essential")


def test_token_is_cached_until_expiry(client, session) -> None:
    client.fetch_feed("essential")
    client.fetch_feed("advanced")
    assert len(session.calls_for("POST")) == 1

    client._token_expires_at = datetime(2000, 1, 1, tzinfo=timezone.utc)
    client.fetch_feed("essential")
    assert len(session.calls_for("POST")) == 2


def test_token_missing_access_token_raises(client, session) -> None:
    session.token = MagicMock(ok=True, json=MagicMock(return_value={}))

    with pytest.raises(CSISAuthError):
        client.fetch_feed("essential")


def test_token_error_surfaces_response_body(client, session) -> None:
    session.token = MagicMock(
        ok=False, status_code=401, text='{"error": "invalid_client"}'
    )

    with pytest.raises(CSISAuthError, match="invalid_client"):
        client.fetch_feed("essential")
