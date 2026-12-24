from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import stix2
from connector.client_api import ElasticApiClient
from connector.converter_to_stix import ConverterToStix

CASE_ID = "case-1"


def _make_client(kibana_url: str = "https://kibana.example") -> ElasticApiClient:
    config = MagicMock()
    config.url = "https://es.example:9243"
    config.kibana_url = kibana_url
    config.verify_ssl = True
    config.ca_cert = None
    config.api_key.get_secret_value.return_value = "test-key"
    return ElasticApiClient(MagicMock(), config)


def _response(status_code: int, comments=None, total: int = 0) -> MagicMock:
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = {
        "comments": comments or [],
        "page": 1,
        "per_page": 100,
        "total": total,
    }
    return response


def _comments(count: int, start: int = 0) -> list:
    return [
        {"id": f"c-{i}", "comment": f"comment {i}"} for i in range(start, start + count)
    ]


@patch("connector.client_api.requests.get")
def test_get_case_comments_reads_single_page(mock_get):
    mock_get.return_value = _response(200, _comments(3), total=3)
    client = _make_client()

    comments = client.get_case_comments(CASE_ID)

    assert len(comments) == 3
    assert mock_get.call_count == 1
    url = mock_get.call_args.args[0]
    assert url == "https://kibana.example/api/cases/case-1/comments/_find"
    assert mock_get.call_args.kwargs["params"] == {"page": 1, "perPage": 100}


@patch("connector.client_api.requests.get")
def test_get_case_comments_follows_pages_until_total(mock_get):
    mock_get.side_effect = [
        _response(200, _comments(100), total=150),
        _response(200, _comments(50, start=100), total=150),
    ]
    client = _make_client()

    comments = client.get_case_comments(CASE_ID)

    assert len(comments) == 150
    assert mock_get.call_count == 2
    assert mock_get.call_args_list[1].kwargs["params"] == {"page": 2, "perPage": 100}


@patch("connector.client_api.requests.get")
def test_get_case_comments_returns_empty_list_when_first_page_fails(mock_get):
    mock_get.return_value = _response(404)
    client = _make_client()

    assert client.get_case_comments(CASE_ID) == []
    assert mock_get.call_count == 1


@patch("connector.client_api.requests.get")
def test_get_case_comments_keeps_first_pages_when_a_later_page_fails(mock_get):
    mock_get.side_effect = [
        _response(200, _comments(100), total=150),
        _response(500),
    ]
    client = _make_client()

    comments = client.get_case_comments(CASE_ID)

    assert len(comments) == 100
    assert mock_get.call_count == 2


def test_comment_author_prefers_full_name_from_snake_case_payload():
    comment = {
        "comment": "hello",
        "created_by": {
            "full_name": "Jane Doe",
            "username": "jdoe",
            "email": "jane@example.com",
        },
    }

    assert ConverterToStix._get_comment_author(comment) == "Jane Doe"


def test_comment_author_falls_back_to_username_then_email():
    assert (
        ConverterToStix._get_comment_author(
            {"created_by": {"username": "jdoe", "email": "jane@example.com"}}
        )
        == "jdoe"
    )
    assert (
        ConverterToStix._get_comment_author(
            {"created_by": {"email": "jane@example.com"}}
        )
        == "jane@example.com"
    )


def test_comment_author_reads_legacy_camel_case_key():
    assert (
        ConverterToStix._get_comment_author({"createdBy": {"username": "legacy"}})
        == "legacy"
    )


def test_comment_author_is_unknown_when_missing():
    assert ConverterToStix._get_comment_author({}) == "Unknown"
    assert (
        ConverterToStix._get_comment_author({"created_by": "not-a-dict"}) == "Unknown"
    )


def _make_converter() -> ConverterToStix:
    helper = MagicMock()
    helper.connect_name = "Elastic Security Incidents"
    return ConverterToStix(helper, MagicMock(), stix2.TLP_AMBER)


def test_case_comment_note_uses_real_author_in_abstract():
    converter = _make_converter()
    comment = {
        "id": "30a3ca40-1a59-41c2-a5df-4cfb899444fb",
        "comment": "Escalated to the SOC",
        "created_at": "2026-12-23T14:02:45.739Z",
        "created_by": {"full_name": "Jane Doe", "username": "jdoe"},
    }

    note = converter.create_case_comment_note(
        "incident--11111111-1111-4111-8111-111111111111", comment
    )

    assert note is not None
    assert note.abstract == "Case comment by Jane Doe"
    assert note.content == "Escalated to the SOC"
    assert note.created == datetime(
        2026, 12, 23, 14, 2, 45, 739000, tzinfo=timezone.utc
    )
    assert note.external_references[0]["external_id"] == comment["id"]


def test_case_comment_note_is_none_without_text():
    converter = _make_converter()

    assert (
        converter.create_case_comment_note(
            "incident--11111111-1111-4111-8111-111111111111", {"comment": ""}
        )
        is None
    )
