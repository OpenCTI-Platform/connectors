"""Tests for the standard connector errors raised by the MISP API client."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import requests
from api_client.client import MISPClient
from connectors_sdk import (
    DataConversionError,
    ErrorStore,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    ProviderApiNotFoundError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)
from pydantic import HttpUrl
from pymisp import MISPServerError, PyMISPError, PyMISPUnexpectedResponse


def _client() -> MISPClient:
    return MISPClient(
        url=HttpUrl("https://misp.local"),
        key="k",
        timeout=1,
        backoff=timedelta(0),
        logger=MagicMock(),
    )


def _search(client: MISPClient) -> list:
    return list(
        client.search_events(
            date_field_filter="timestamp",
            date_value_filter=datetime(2026, 1, 1, tzinfo=timezone.utc),
            datetime_attribute="timestamp",
            keyword="",
            included_tags=[],
            excluded_tags=[],
            included_org_creators=[],
            excluded_org_creators=[],
            enforce_warning_list=False,
            with_attachments=False,
            limit=10,
        )
    )


@patch("api_client.client.PyMISP")
def test_client_should_not_connect_to_misp_when_created(mock_pymisp) -> None:
    _client()

    mock_pymisp.assert_not_called()


@patch("api_client.client.PyMISP")
def test_search_should_raise_authentication_error_when_misp_refuses_the_key(
    mock_pymisp,
) -> None:
    mock_pymisp.side_effect = PyMISPError("Unable to get the user settings: (403)")

    with pytest.raises(ProviderApiAuthenticationError):
        _search(_client())


@patch("api_client.client.PyMISP")
def test_search_should_raise_connection_error_when_pymisp_wraps_a_network_failure(
    mock_pymisp,
) -> None:
    # PyMISP raises its error while handling the requests one
    wrapped = PyMISPError("Unable to connect to MISP (https://misp.local/)")
    wrapped.__context__ = requests.exceptions.ConnectionError("Connection refused")
    mock_pymisp.side_effect = wrapped

    with pytest.raises(ProviderApiConnectionError):
        _search(_client())


@pytest.mark.parametrize(
    ("pymisp_error", "expected_error"),
    [
        (requests.exceptions.ConnectTimeout(), ProviderApiTimeoutError),
        (requests.exceptions.SSLError(), ProviderApiConnectionError),
        (MISPServerError("Error code 500"), ProviderApiServerError),
        # A wrong MISP_URL answering an HTML page
        (
            PyMISPUnexpectedResponse("Unknown error: <html>Login</html>"),
            ProviderApiInvalidResponseError,
        ),
    ],
)
@patch("api_client.client.PyMISP")
def test_search_should_raise_standard_error_when_misp_cannot_be_reached(
    mock_pymisp, pymisp_error, expected_error
) -> None:
    mock_pymisp.side_effect = pymisp_error

    with pytest.raises(expected_error):
        _search(_client())


@pytest.mark.parametrize(
    ("errors", "expected_error"),
    [
        ((401, {"message": "Authentication failed"}), ProviderApiAuthenticationError),
        ((403, {"message": "Forbidden"}), ProviderApiAuthorizationError),
        ((404, {"message": "Not found"}), ProviderApiNotFoundError),
        ((429, {"message": "Too many requests"}), ProviderApiRateLimitError),
        ((400, {"message": "Invalid filter"}), ProviderApiUnknownError),
        ("The response is empty.", ProviderApiInvalidResponseError),
    ],
)
@patch("api_client.client.PyMISP")
def test_search_should_raise_standard_error_when_misp_answers_an_error(
    mock_pymisp, errors, expected_error
) -> None:
    mock_pymisp.return_value.search.return_value = {"errors": errors}

    with pytest.raises(expected_error):
        _search(_client())


@pytest.mark.parametrize("answer", [{}, "<html>Maintenance</html>"])
@patch("api_client.client.PyMISP")
def test_search_should_raise_invalid_response_when_misp_answers_no_list(
    mock_pymisp, answer
) -> None:
    mock_pymisp.return_value.search.return_value = answer

    with pytest.raises(ProviderApiInvalidResponseError):
        _search(_client())


@patch("api_client.client.PyMISP")
def test_search_should_retry_a_page_when_the_response_is_cut_off(mock_pymisp) -> None:
    mock_pymisp.return_value.search.side_effect = [
        requests.exceptions.ChunkedEncodingError(),
        requests.exceptions.ReadTimeout(),
        [],
    ]

    _search(_client())

    assert mock_pymisp.return_value.search.call_count == 3


@patch("api_client.client.PyMISP")
def test_search_should_raise_connection_error_when_every_retry_fails(
    mock_pymisp,
) -> None:
    mock_pymisp.return_value.search.side_effect = requests.exceptions.ConnectionError()
    client = _client()

    with pytest.raises(ProviderApiConnectionError):
        _search(client)

    # The first attempt, then the 3 retries
    assert mock_pymisp.return_value.search.call_count == 4


@patch("api_client.client.PyMISP")
def test_search_should_not_retry_an_ssl_error(mock_pymisp) -> None:
    mock_pymisp.return_value.search.side_effect = requests.exceptions.SSLError()

    with pytest.raises(ProviderApiConnectionError):
        _search(_client())

    assert mock_pymisp.return_value.search.call_count == 1


@patch("api_client.client.PyMISP")
def test_search_should_skip_and_record_a_malformed_event(mock_pymisp) -> None:
    mock_pymisp.return_value.search.side_effect = [
        [
            {"Event": {"id": "1", "Attribute": "not a list"}},
            {"Event": {"id": "2"}},
        ],
        [],
    ]

    events = _search(_client())

    assert [event.Event.id for event in events] == ["2"]
    errors = ErrorStore().get_errors()
    assert len(errors) == 1
    assert isinstance(errors[0], DataConversionError)
    assert "MISP event 1" in str(errors[0])
