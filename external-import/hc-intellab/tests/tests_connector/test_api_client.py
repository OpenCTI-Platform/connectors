from datetime import datetime, timezone

import pytest
from conftest import API_URL
from hc_intellab_client import DataApiFormatError, HcIntellabClient


def bundle(**overrides):
    body = {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000000",
        "objects": [{"type": "threat-actor", "id": "threat-actor--1", "name": "Demo"}],
        "x_hc_pagination": {"total": 3, "limit": 2, "offset": 0, "nextOffset": 2},
        "x_hc_sync": {"syncedAt": "2026-12-15T10:00:00.000Z", "updatedSince": None},
    }
    body.update(overrides)
    return body


@pytest.fixture
def client(monkeypatch):
    client = HcIntellabClient(api_url=API_URL, export_key="secret")
    calls = []

    def fake_get(path, params=None, **kwargs):
        calls.append({"path": path, "params": params})
        return client.next_body

    monkeypatch.setattr(client, "_get", fake_get)
    client.calls = calls
    client.next_body = bundle()
    return client


def test_the_url_is_split_into_base_and_api_id():
    client = HcIntellabClient(api_url=API_URL + "/", export_key="secret")

    assert client._base_url == "https://kong.example.test/v1/data-api"
    assert client._api_id == "api_123"


def test_a_url_without_an_api_id_is_rejected():
    with pytest.raises(ValueError):
        HcIntellabClient(api_url="api_123", export_key="secret")


def test_the_auth_code_is_sent_in_the_export_key_header():
    client = HcIntellabClient(api_url=API_URL, export_key="secret")

    assert client.session_headers == {"X-Export-Key": "secret"}


def test_read_page_sends_paging_and_returns_the_page(client):
    page = client.read_page(limit=2, offset=0)

    assert client.calls == [{"path": "api_123", "params": {"limit": 2, "offset": 0}}]
    assert page.objects[0]["name"] == "Demo"
    assert page.pagination.next_offset == 2
    assert page.sync.synced_at == datetime(2026, 12, 15, 10, tzinfo=timezone.utc)
    assert page.sync.deleted == []


def test_read_page_sends_updated_since(client):
    since = datetime(2026, 12, 1, tzinfo=timezone.utc)
    client.next_body = bundle(
        x_hc_sync={
            "syncedAt": "2026-12-15T10:00:00.000Z",
            "updatedSince": "2026-12-01T00:00:00.000Z",
            "deleted": [
                {
                    "id": "ent_9",
                    "deletedAt": "2026-12-10T00:00:00.000Z",
                    "stixId": "malware--9",
                }
            ],
        }
    )

    page = client.read_page(limit=100, offset=0, updated_since=since)

    assert client.calls[0]["params"]["updatedSince"] == "2026-12-01T00:00:00+00:00"
    assert page.sync.deleted[0].stix_id == "malware--9"


def test_a_json_data_api_is_reported_clearly(client):
    client.next_body = {"schema": "json", "entities": []}

    with pytest.raises(DataApiFormatError, match="STIX 2.1"):
        client.read_page(limit=100)
