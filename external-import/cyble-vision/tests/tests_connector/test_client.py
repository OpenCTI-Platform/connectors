from datetime import datetime, timezone

import pytest
from connectors_sdk import ApiClientError
from cyble_client.api_client import to_vision_timestamp
from cyble_client.engine_client import CybleEngineClient
from cyble_client.engine_dates import iso_date, next_page, parse_engine_datetime


def test_to_vision_timestamp_uses_milliseconds_and_z():
    value = datetime(2026, 10, 1, 3, 7, 31, 859433, tzinfo=timezone.utc)
    assert to_vision_timestamp(value) == "2026-10-01T03:07:31.859Z"


def test_engine_date_formats():
    assert iso_date(datetime(2026, 10, 12, 15, tzinfo=timezone.utc)) == "2026-10-12"
    assert parse_engine_datetime("2026-10-13").day == 13
    assert parse_engine_datetime("2025-07-14 14:50:20").hour == 14
    assert next_page(1, 50, 51) == 2
    assert next_page(2, 50, 51) is None
    assert next_page(2, 50, 50) is None


class _Logger:
    def info(self, *args, **kwargs):
        return None

    def warning(self, *args, **kwargs):
        return None


def test_engine_client_walks_advisory_pages():
    client = CybleEngineClient(
        base_url="https://api.cyble.ai",
        api_token="test",
        page_size=2,
        logger=_Logger(),
    )
    calls = []

    def fake_get(path, params=None):
        calls.append(params["page"])
        page = int(params["page"])
        rows = [{"id": page}, {"id": page + 10}]
        return {
            "success": True,
            "data": {
                "pagination": {"page": str(page), "items_per_page": "2", "total": 6},
                "reports": rows,
            },
        }

    client._get = fake_get
    pages = list(
        client.iter_advisories(
            since=datetime(2026, 10, 12, tzinfo=timezone.utc),
            until=datetime(2026, 10, 13, tzinfo=timezone.utc),
        )
    )
    assert calls == [1, 2, 3]
    assert len(pages) == 3


def _alerts_client(response):
    from cyble_client import CybleVisionClient

    class _ErrorLogger(_Logger):
        def error(self, *args, **kwargs):
            return None

    client = CybleVisionClient(
        base_url="https://bifrost.cyble.ai",
        api_token="test",
        page_size=100,
        logger=_ErrorLogger(),
    )
    client._post = lambda path, json=None: response
    return client


def _pages(client):
    now = datetime.now(timezone.utc)
    return list(
        client.iter_alerts(service="github", since=now, until=now, exclude_statuses=[])
    )


def test_missing_service_key_is_an_empty_result():
    assert _pages(_alerts_client({"success": True, "data": {}})) == []


@pytest.mark.parametrize(
    "response",
    [
        {"success": False, "data": {}},
        {"success": True, "data": {"github": 0}},
        {"success": True},
        {"success": True, "data": None},
        "not json",
    ],
)
def test_error_envelopes_raise_instead_of_reading_as_empty(response):
    with pytest.raises(ApiClientError):
        _pages(_alerts_client(response))


def test_short_page_does_not_stop_pagination():
    # A server-side cap lower than page_size returns short pages: the walk
    # must go on, with skip advancing by what was actually returned.
    pages = [[{"id": "a"}, {"id": "b"}], [{"id": "c"}], []]
    skips = []
    client = _alerts_client(None)

    def post(path, json=None):
        skips.append(json["skip"])
        return {"success": True, "data": {"github": pages[len(skips) - 1]}}

    client._post = post

    assert _pages(client) == pages[:2]
    assert skips == [0, 2, 3]
