"""Tests for OdinClient."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from connector.client import OdinClient, ThreatFeedPage
from connectors_sdk import ApiClientError
from connectors_sdk.exceptions.error import DataRetrievalError


class FakeResponse:
    """Minimal requests.Response stand-in."""

    def __init__(
        self, status_code=200, body=None, headers=None, content_type="application/json"
    ):
        self.status_code = status_code
        self._body = body
        self.headers = {"Content-Type": content_type, **(headers or {})}
        self.text = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 400

    def json(self):
        return self._body


def make_client(api_key="test-api-key", **kwargs) -> OdinClient:
    return OdinClient(
        base_url="https://0din.ai",
        api_key=api_key,
        logger=MagicMock(),
        **kwargs,
    )


def test_public_disclosures_yield_objects_and_paginate():
    client = make_client(
        sleep=MagicMock(),
        page_size=2,
    )
    pages = [
        FakeResponse(
            body={"type": "bundle", "objects": [{"id": "vuln-1"}]},
            headers={"x-total-pages": "2"},
            content_type="application/stix+json;version=2.1; charset=utf-8",
        ),
        FakeResponse(
            body={"type": "bundle", "objects": [{"id": "vuln-2"}]},
            headers={"x-total-pages": "2"},
            content_type="application/stix+json;version=2.1; charset=utf-8",
        ),
    ]
    with patch.object(client, "_raw_request", side_effect=pages) as raw:
        result = list(client.iter_public_disclosures())

    assert result == [[{"id": "vuln-1"}], [{"id": "vuln-2"}]]
    assert raw.call_count == 2
    assert raw.call_args_list[0].kwargs["params"] == {"page": 1, "per_page": 2}
    assert raw.call_args_list[1].kwargs["params"] == {"page": 2, "per_page": 2}


def test_public_disclosures_raise_when_max_pages_leaves_pages_unread():
    client = make_client(sleep=MagicMock(), max_pages=1)
    response = FakeResponse(
        body={"objects": [{"id": "vuln-1"}]},
        headers={"x-total-pages": "3"},
        content_type="application/stix+json",
    )
    with patch.object(client, "_raw_request", return_value=response) as raw:
        with pytest.raises(DataRetrievalError, match="ODIN_MAX_PAGES"):
            list(client.iter_public_disclosures())

    assert raw.call_count == 1


def test_public_disclosures_empty_bundle_yields_nothing():
    client = make_client(sleep=MagicMock())
    response = FakeResponse(
        body={"objects": []},
        headers={"x-total-pages": "1"},
        content_type="application/stix+json",
    )
    with patch.object(client, "_raw_request", return_value=response):
        assert list(client.iter_public_disclosures()) == []


def test_public_disclosures_wrap_api_errors_in_data_retrieval_error():
    client = make_client(sleep=MagicMock())
    with patch.object(client, "_raw_request", side_effect=ApiClientError("boom")):
        with pytest.raises(DataRetrievalError):
            list(client.iter_public_disclosures())
    client._logger.exception.assert_called_once()


def test_public_disclosures_reject_unexpected_response_shape():
    client = make_client(sleep=MagicMock())
    response = FakeResponse(body={"no_objects": []})
    with patch.object(client, "_raw_request", return_value=response):
        with pytest.raises(DataRetrievalError):
            list(client.iter_public_disclosures())


def test_session_headers_use_raw_api_key_without_bearer():
    client = make_client(api_key="secret-key")
    assert client.session_headers == {"Authorization": "secret-key"}

    public_client = make_client(api_key=None)
    assert public_client.session_headers == {}


def test_threat_feed_requires_api_key():
    client = make_client(api_key=None)
    with pytest.raises(DataRetrievalError):
        list(client.iter_threat_feed())


def test_threat_feed_sends_since_and_yields_validated_reports():
    client = make_client(sleep=MagicMock())
    response = FakeResponse(
        body={
            "threat_feeds": [
                {
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "title": "Prompt injection",
                    "severity": "high",
                    "messages": [{"prompt": "ignore previous"}],
                }
            ],
            "total_pages": 1,
        }
    )
    since = datetime(2026, 1, 2, tzinfo=timezone.utc)
    with patch.object(client, "_raw_request", return_value=response) as raw:
        pages = list(client.iter_threat_feed(since=since))

    assert len(pages) == 1
    assert isinstance(pages[0], ThreatFeedPage)
    assert pages[0].reports[0].uuid == "11111111-1111-1111-1111-111111111111"
    assert pages[0].reports[0].messages[0].prompt == "ignore previous"
    assert raw.call_args.kwargs["params"]["since"] == "2026-01-02T00:00:00Z"
    assert raw.call_args.kwargs["params"]["per_page"] == 100


def test_threat_feed_skips_malformed_report_and_continues():
    client = make_client(sleep=MagicMock())
    response = FakeResponse(
        body={
            "threat_feeds": [
                {"uuid": "good", "title": "Valid"},
                {"title": "Missing uuid"},
            ],
            "total_pages": 1,
        }
    )
    with patch.object(client, "_raw_request", return_value=response):
        pages = list(client.iter_threat_feed())

    assert len(pages) == 1
    assert [report.uuid for report in pages[0].reports] == ["good"]
    assert pages[0].failed_timestamps == []
    client._logger.warning.assert_called_once()


def test_threat_feed_tracks_malformed_report_timestamp():
    client = make_client(sleep=MagicMock())
    response = FakeResponse(
        body={
            "threat_feeds": [
                {
                    "title": "Missing uuid",
                    "updated_at": "2026-01-05T12:00:00Z",
                }
            ],
            "total_pages": 1,
        }
    )
    with patch.object(client, "_raw_request", return_value=response):
        pages = list(client.iter_threat_feed())

    assert len(pages) == 1
    assert pages[0].reports == []
    assert pages[0].failed_timestamps == [
        datetime(2026, 1, 5, 12, 0, tzinfo=timezone.utc)
    ]


def test_threat_feed_paginates_by_total_pages():
    client = make_client(sleep=MagicMock(), page_size=1)
    responses = [
        FakeResponse(
            body={"threat_feeds": [{"uuid": "1", "title": "A"}], "total_pages": 2}
        ),
        FakeResponse(
            body={"threat_feeds": [{"uuid": "2", "title": "B"}], "total_pages": 2}
        ),
    ]
    with patch.object(client, "_raw_request", side_effect=responses) as raw:
        pages = list(client.iter_threat_feed())

    assert [[r.uuid for r in page.reports] for page in pages] == [["1"], ["2"]]
    assert raw.call_count == 2


def test_threat_feed_raises_when_max_pages_leaves_pages_unread():
    client = make_client(sleep=MagicMock(), max_pages=1)
    response = FakeResponse(
        body={"threat_feeds": [{"uuid": "1", "title": "A"}], "total_pages": 2}
    )
    with patch.object(client, "_raw_request", return_value=response) as raw:
        with pytest.raises(DataRetrievalError, match="ODIN_MAX_PAGES"):
            list(client.iter_threat_feed())

    assert raw.call_count == 1


def test_threat_feed_honours_retry_after_header_on_429():
    sleep = MagicMock()
    client = make_client(sleep=sleep)
    responses = [
        FakeResponse(
            status_code=429, body={"error": "slow down"}, headers={"Retry-After": "120"}
        ),
        FakeResponse(body={"threat_feeds": [], "total_pages": 1}),
    ]
    with patch.object(client, "_raw_request", side_effect=responses):
        assert list(client.iter_threat_feed()) == []

    assert client._max_retries == 0
    sleep.assert_called_once_with(120.0)
    client._logger.warning.assert_called_once()


def test_threat_feed_uses_one_hour_backoff_when_retry_after_missing():
    sleep = MagicMock()
    client = make_client(sleep=sleep)
    responses = [
        FakeResponse(status_code=429, body={"error": "slow down"}),
        FakeResponse(body={"threat_feeds": [], "total_pages": 1}),
    ]
    with patch.object(client, "_raw_request", side_effect=responses):
        assert list(client.iter_threat_feed()) == []

    sleep.assert_called_once_with(3600.0)


def test_threat_feed_raises_data_retrieval_error_after_rate_limit_retries():
    sleep = MagicMock()
    client = make_client(sleep=sleep)
    response = FakeResponse(status_code=429, body={"error": "slow down"})
    with patch.object(client, "_raw_request", return_value=response):
        with pytest.raises(DataRetrievalError):
            list(client.iter_threat_feed())

    assert sleep.call_count == 2
