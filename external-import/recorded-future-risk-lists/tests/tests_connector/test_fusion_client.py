from unittest.mock import MagicMock

import pytest
from connectors_sdk import ApiServerError
from recorded_future_client import FusionClient


def _response(content=b"", headers=None):
    response = MagicMock(ok=True, headers=headers or {})
    response.__enter__.return_value = response
    response.iter_content.return_value = [content]
    return response


def test_get_etag_sends_a_head_on_the_encoded_v3_path(monkeypatch):
    client = FusionClient("token", user_agent="test")
    raw_request = MagicMock(return_value=_response(headers={"ETag": '"abc"'}))
    monkeypatch.setattr(client, "_raw_request", raw_request)

    assert client.get_etag("/public/opencti/default_ip.csv") == '"abc"'
    raw_request.assert_called_once_with(
        "HEAD", "files/%2Fpublic%2Fopencti%2Fdefault_ip.csv"
    )


def test_iter_csv_rows_streams_the_file_and_keeps_multiline_fields(monkeypatch):
    client = FusionClient("token", user_agent="test")
    content = b'Name,Risk,Links\n1.2.3.4,80,"{\n}"\n5.6.7.8,90,{}\n'
    monkeypatch.setattr(
        client, "_raw_request", MagicMock(return_value=_response(content))
    )

    rows = list(client.iter_csv_rows("/public/opencti/default_ip.csv"))

    assert rows == [
        {"Name": "1.2.3.4", "Risk": "80", "Links": "{\n}"},
        {"Name": "5.6.7.8", "Risk": "90", "Links": "{}"},
    ]


def test_session_sends_the_recorded_future_token():
    assert (
        FusionClient("token", user_agent="test").session_headers["X-RFToken"] == "token"
    )


@pytest.mark.parametrize(
    "status_code, expected", [(200, True), (401, False), (403, False)]
)
def test_has_vulnerability_module(monkeypatch, status_code, expected):
    client = FusionClient("token", user_agent="test")
    response = MagicMock(ok=status_code == 200, status_code=status_code)
    monkeypatch.setattr(client, "_raw_request", MagicMock(return_value=response))

    assert client.has_vulnerability_module() is expected


def test_has_vulnerability_module_raises_on_server_error(monkeypatch):
    client = FusionClient("token", user_agent="test")
    response = MagicMock(ok=False, status_code=500, headers={})
    monkeypatch.setattr(client, "_raw_request", MagicMock(return_value=response))

    with pytest.raises(ApiServerError):
        client.has_vulnerability_module()


def test_iter_csv_rows_reads_cells_larger_than_the_default_csv_limit(monkeypatch):
    client = FusionClient("token", user_agent="test")
    links = "x" * 200_000  # default csv.field_size_limit() is 131,072
    content = f"Name,Links\n1.2.3.4,{links}\n".encode()
    monkeypatch.setattr(
        client, "_raw_request", MagicMock(return_value=_response(content))
    )

    rows = list(client.iter_csv_rows("/public/opencti/default_ip.csv"))

    assert rows[0]["Links"] == links
