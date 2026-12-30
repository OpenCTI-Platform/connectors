"""Tests of the HTTP clients, with fake answers."""

import json
from datetime import datetime, timezone
from typing import Any

import pytest
import requests
from conftest import free_row, real_time_row
from connectors_sdk import ApiClientError, ApiUnauthorizedError
from tajapps_client import FreeFeedClient, InvalidCursorError, RealTimeClient


def answer(monkeypatch: Any, client: Any, status: int, body: Any) -> list[tuple]:
    """Give this answer to every request. Return the requests received."""
    received: list[tuple] = []

    def request(method: str, path: str, **kwargs: Any) -> requests.Response:
        received.append((method, client._build_url(path), kwargs))
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        response.headers["Content-Type"] = "application/json"
        return response

    monkeypatch.setattr(client, "_raw_request", request)
    return received


def test_free_feed(monkeypatch):
    client = FreeFeedClient("https://feed.example/iocs/all.json")
    received = answer(
        monkeypatch,
        client,
        200,
        {"generated_at": "2026-12-28T10:00:00Z", "iocs": [free_row()]},
    )

    feed = client.get_feed()

    assert received[0][:2] == ("GET", "https://feed.example/iocs/all.json")
    assert len(feed.rows) == 1 and feed.withdrawn == []
    assert "Authorization" not in client.session_headers


def test_real_time_first_page(monkeypatch):
    client = RealTimeClient("https://feed.example/v1", "tcf_test")
    received = answer(
        monkeypatch,
        client,
        200,
        {"indicators": [real_time_row()], "next": "n", "resume": "r"},
    )

    page = client.get_page(
        "live",
        since=datetime(2026, 12, 1, tzinfo=timezone.utc),
        indicator_classes=["c2", "payload"],
        countries=["IN", "TR"],
    )

    assert (page.next_cursor, page.resume_cursor) == ("n", "r")
    assert received[0][1] == "https://feed.example/v1/indicators"
    assert received[0][2]["params"] == {
        "collection": "live",
        "class": "c2,payload",
        "country": "IN,TR",
        "limit": 500,
        "since": "2026-12-01T00:00:00Z",
    }
    assert client.session_headers["Authorization"] == "Bearer tcf_test"
    assert "OpenCTI" in client.session_headers["User-Agent"]


def test_a_cursor_replaces_the_date(monkeypatch):
    client = RealTimeClient("https://feed.example/v1", "tcf_test")
    received = answer(monkeypatch, client, 200, {"indicators": []})

    client.get_page(
        "historical",
        since=datetime.now(timezone.utc),
        cursor="abc",
        indicator_classes=["c2"],
    )

    params = received[0][2]["params"]
    assert params["cursor"] == "abc"
    assert "since" not in params and "country" not in params


@pytest.mark.parametrize(
    ("status", "cursor", "error"),
    [
        (400, "old", InvalidCursorError),
        (400, None, ApiClientError),
        (401, "old", ApiUnauthorizedError),
    ],
)
def test_errors(monkeypatch, status, cursor, error):
    client = RealTimeClient("https://feed.example/v1", "tcf_test")
    answer(monkeypatch, client, status, {"error": {"code": "x", "message": "y"}})

    with pytest.raises(error) as raised:
        client.get_page("live", cursor=cursor, indicator_classes=["c2"])
    assert type(raised.value) is error
