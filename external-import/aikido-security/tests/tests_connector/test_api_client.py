"""Tests for `AikidoClient`, with the Aikido API mocked by `requests-mock`."""

from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from aikido_api_mocks import API_URL, HOST, MALWARE_URL, TOKEN_URL, make_record
from aikido_client import AikidoClient
from connectors_sdk import ApiServerError, ApiUnauthorizedError

SINCE = datetime.fromtimestamp(1_000, tz=timezone.utc)


@pytest.fixture
def client() -> AikidoClient:
    return AikidoClient(
        base_url=HOST + "/",
        client_id="test-client-id",
        client_secret="test-client-secret",
        logger=MagicMock(),
        max_retries=0,
    )


def mock_pages(requests_mock, pages: list[list[dict]]) -> None:
    """Serve `pages` by page number, and an empty list after them."""

    def callback(request, _context):
        page = int(request.qs["page"][0])
        return pages[page] if page < len(pages) else []

    requests_mock.get(MALWARE_URL, json=callback)


def test_token_is_requested_with_basic_auth_and_sent_as_bearer(
    client, token_mock, requests_mock
):
    requests_mock.get(API_URL + "/workspace", json={"id": 1})

    client.get_workspace()

    assert token_mock.last_request.headers["Authorization"].startswith("Basic ")
    assert token_mock.last_request.json() == {"grant_type": "client_credentials"}
    assert requests_mock.last_request.headers["Authorization"] == "Bearer test-token"


def test_token_is_cached_until_it_expires(client, token_mock, requests_mock):
    requests_mock.get(API_URL + "/workspace", json={"id": 1})

    client.get_workspace()
    client.get_workspace()
    assert token_mock.call_count == 1

    client._token_expires_at = 0
    client.get_workspace()
    assert token_mock.call_count == 2


def test_wrong_credentials_raise_unauthorized(client, requests_mock):
    requests_mock.post(TOKEN_URL, status_code=401, json={"error": "invalid_client"})

    with pytest.raises(ApiUnauthorizedError):
        client.get_workspace()


def test_iter_malware_packages_stops_at_checkpoint(client, token_mock, requests_mock):
    mock_pages(
        requests_mock,
        [
            [make_record(i, 3_000 - i) for i in range(20)],
            [make_record(20, 1_500), make_record(21, 1_000), make_record(22, 999)],
            [make_record(23, 900)],
        ],
    )

    pages = list(client.iter_malware_packages(since=SINCE))

    assert [len(page) for page in pages] == [20, 2]
    # Records updated exactly at the checkpoint are read again.
    assert pages[1][-1].id == 21
    # The page after the checkpoint is never fetched.
    assert [r.qs["page"] for r in requests_mock.request_history[1:]] == [["0"], ["1"]]
    assert requests_mock.request_history[1].qs["per_page"] == ["20"]


def test_iter_malware_packages_stops_at_empty_page(client, token_mock, requests_mock):
    mock_pages(requests_mock, [[make_record(1, 2_000)]])

    pages = list(client.iter_malware_packages(since=SINCE))

    assert [[p.id for p in page] for page in pages] == [[1]]
    assert requests_mock.call_count == 3  # token, page 0, empty page 1


def test_iter_malware_packages_parses_epoch_dates(client, token_mock, requests_mock):
    mock_pages(requests_mock, [[make_record(1, 2_000, version="*", reasons=None)]])

    package = next(client.iter_malware_packages(since=SINCE))[0]

    assert package.last_updated == datetime.fromtimestamp(2_000, tz=timezone.utc)
    assert package.detected_on == datetime.fromtimestamp(1_700, tz=timezone.utc)
    assert package.version == "*"
    assert package.reasons is None


def test_iter_malware_packages_skips_malformed_records(
    client, token_mock, requests_mock
):
    mock_pages(
        requests_mock,
        [
            [
                make_record(1, 2_000),
                {"id": 2, "status": "MALWARE"},
                make_record(3, 1_900),
            ]
        ],
    )

    pages = list(client.iter_malware_packages(since=SINCE))

    assert [p.id for p in pages[0]] == [1, 3]
    client._logger.warning.assert_called_once()


def test_server_error_is_raised(client, token_mock, requests_mock):
    requests_mock.get(MALWARE_URL, status_code=500)

    with pytest.raises(ApiServerError):
        list(client.iter_malware_packages(since=SINCE))
