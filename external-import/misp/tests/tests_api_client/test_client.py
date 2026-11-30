"""Tests for the MISP API client."""

import json
import socket
import threading
import time
from contextlib import contextmanager
from contextlib import nullcontext as does_not_raise
from datetime import date, datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import requests
import responses
import urllib3
from api_client.client import MISPClient
from connectors_sdk import (
    Criticity,
    DataConversionError,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiError,
    ProviderApiInvalidResponseError,
    ProviderApiNotFoundError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)
from pydantic import HttpUrl
from pymisp import PyMISPError
from pymisp.exceptions import MISPServerError, PyMISPUnexpectedResponse

# Minimal HTTP response: empty JSON array (valid MISP restSearch response)
_HTTP_200_JSON = (
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]"
)


@contextmanager
def _delayed_tcp_server(delay_seconds: float):
    """
    Start a TCP server that accepts, waits delay_seconds (simulated hang),
    then sends a valid HTTP JSON response (empty list). Client must use
    a timeout longer than delay_seconds to not raise.
    """
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.listen(1)
    done = threading.Event()

    def accept_delay_then_respond():
        try:
            while not done.is_set():
                server.settimeout(0.5)
                try:
                    conn, _ = server.accept()
                    try:
                        conn.recv(65536)  # consume request
                        time.sleep(delay_seconds)
                        if not done.is_set():
                            conn.sendall(_HTTP_200_JSON)
                    finally:
                        conn.close()
                except socket.timeout:
                    continue
        except OSError:
            pass

    thread = threading.Thread(target=accept_delay_then_respond, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        done.set()
        server.close()
        thread.join(timeout=1.0)


def _add_pymisp_init_mocks(rsps: responses.RequestsMock, base_url: str) -> None:
    """Register responses for PyMISP constructor (getVersion, users/view/me)."""
    rsps.add(
        responses.GET,
        f"{base_url}/servers/getVersion",
        json={"version": "2.4.200", "pymisp_recommended_version": "2.4.200"},
    )
    rsps.add(
        responses.GET,
        f"{base_url}/users/view/me",
        json={
            "User": {"id": 1, "email": "test@test.local"},
            "Role": {"id": 1, "name": "admin"},
            "UserSetting": {},
        },
    )


@pytest.mark.parametrize(
    ("server_delay_seconds", "client_timeout_seconds", "expected_exception"),
    [
        (1, 0.5, pytest.raises(ProviderApiTimeoutError)),
        (0.5, 1.0, does_not_raise()),
    ],
)
def test_search_events_timeout_behavior(
    server_delay_seconds, client_timeout_seconds, expected_exception
) -> None:
    """
    Simulate a non-responding server: a real TCP server accepts the connection but
    never sends data. The client must raise ProviderApiTimeoutError after the
    configured timeout (retries disabled: the server answers one connection at a
    time, the retries are tested below).
    """
    with _delayed_tcp_server(server_delay_seconds) as base_url:
        with responses.RequestsMock(
            passthru_prefixes=(base_url,),
            assert_all_requests_are_fired=False,
        ) as rsps:
            _add_pymisp_init_mocks(rsps, base_url)
            # POST goes to delayed server: it hangs briefly then returns [] -> no timeout
            client = MISPClient(
                url=HttpUrl(base_url),
                key="test-api-key",
                timeout=client_timeout_seconds,
                retry=0,
            )

            gen = client.search_events(
                date_field_filter="timestamp",
                date_value_filter=datetime.now(timezone.utc),
                datetime_attribute="timestamp",
                keyword="",
                included_tags=[],
                excluded_tags=[],
                included_org_creators=[],
                excluded_org_creators=[],
                enforce_warning_list=False,
                with_attachments=False,
                limit=10,
                page=1,
            )

            # No exception: server answered before timeout
            with expected_exception:
                list(gen)


def _run_search(client: MISPClient, date_field_filter: str, date_value) -> None:
    """Consume search_events with the given date filter."""
    list(
        client.search_events(
            date_field_filter=date_field_filter,
            date_value_filter=date_value,
            datetime_attribute="date",
            keyword="",
            included_tags=[],
            excluded_tags=[],
            included_org_creators=[],
            excluded_org_creators=[],
            enforce_warning_list=False,
            with_attachments=False,
            limit=10,
            page=1,
        )
    )


def _mocked_client(mock_pymisp, pages: list) -> MISPClient:
    """A client whose PyMISP.search() answers the given pages in order."""
    mock_pymisp.return_value.search.side_effect = pages
    return MISPClient(
        url=HttpUrl("https://misp.local"), key="k", timeout=1, logger=MagicMock()
    )


def _sent(client: MISPClient, field: str) -> list:
    """(page, value of the date filter) of every search() call, in order."""
    return [
        (call.kwargs["page"], call.kwargs[field])
        for call in client._client.search.call_args_list
    ]


# Not a valid event for the model: skipped with a warning, still a non-empty page.
_PAGE = [{"Event": {"id": "1"}}]
_START = datetime(2026, 1, 1, 13, 45, tzinfo=timezone.utc)


@pytest.mark.filterwarnings("ignore::UserWarning")
@patch("api_client.client.PyMISP")
def test_date_from_keeps_the_datetime_when_misp_answers_it(mock_pymisp) -> None:
    """Recent MISP versions answer the timestamp: no fallback request."""
    client = _mocked_client(mock_pymisp, [_PAGE, _PAGE, []])

    _run_search(client, "date_from", _START)

    assert _sent(client, "date_from") == [(1, _START), (2, _START), (3, _START)]
    assert client._client.search.call_args.kwargs["order"] == "Event.id ASC"


@pytest.mark.filterwarnings("ignore::UserWarning")
@patch("api_client.client.PyMISP")
def test_date_from_falls_back_to_the_date_string_and_keeps_it(mock_pymisp) -> None:
    """Page 1 empty with the timestamp: retried as YYYY-MM-DD, kept for page 2+."""
    client = _mocked_client(mock_pymisp, [[], _PAGE, _PAGE, []])

    _run_search(client, "date_from", _START)

    assert _sent(client, "date_from") == [
        (1, _START),
        (1, "2026-01-01"),
        (2, "2026-01-01"),
        (3, "2026-01-01"),
    ]


@pytest.mark.filterwarnings("ignore::UserWarning")
@patch("api_client.client.PyMISP")
def test_date_from_tries_the_format_that_worked_first_on_the_next_run(
    mock_pymisp,
) -> None:
    """The format that answered is remembered and tried first on the next run."""
    client = _mocked_client(mock_pymisp, [[], _PAGE, [], _PAGE, []])
    _run_search(client, "date_from", _START)
    client._client.search.reset_mock()

    _run_search(client, "date_from", _START)

    assert _sent(client, "date_from") == [(1, "2026-01-01"), (2, "2026-01-01")]


@patch("api_client.client.PyMISP")
def test_date_from_logs_a_warning_when_both_formats_return_nothing(
    mock_pymisp,
) -> None:
    """Nothing in either format: one warning naming both formats, no more calls."""
    client = _mocked_client(mock_pymisp, [[], []])

    _run_search(client, "date_from", _START)

    assert _sent(client, "date_from") == [(1, _START), (1, "2026-01-01")]
    client._logger.warning.assert_called_once()
    assert "2026-01-01" in client._logger.warning.call_args.args[0]
    assert client._logger.debug.call_count == 2


@pytest.mark.filterwarnings("ignore::UserWarning")
@patch("api_client.client.PyMISP")
def test_date_from_logs_info_when_nothing_is_new_after_a_format_answered(
    mock_pymisp,
) -> None:
    """Once a format has returned events, an empty run is info, not a warning."""
    client = _mocked_client(mock_pymisp, [_PAGE, [], [], []])
    _run_search(client, "date_from", _START)

    _run_search(client, "date_from", _START)

    client._logger.warning.assert_not_called()
    client._logger.info.assert_called_once()
    assert "no new event" in client._logger.info.call_args.args[0]


@patch("api_client.client.PyMISP")
def test_date_from_string_is_the_utc_date(mock_pymisp) -> None:
    """2026-01-02T01:00+05:00 is 2026-01-01T20:00Z: the date sent is 2026-01-01."""
    client = _mocked_client(mock_pymisp, [[], []])
    start = datetime(2026, 1, 2, 1, 0, tzinfo=timezone(timedelta(hours=5)))

    _run_search(client, "date_from", start)

    assert _sent(client, "date_from")[1] == (1, "2026-01-01")


@patch("api_client.client.PyMISP")
def test_date_from_accepts_a_plain_date(mock_pymisp) -> None:
    """A plain date also gets its YYYY-MM-DD fallback."""
    client = _mocked_client(mock_pymisp, [[], []])

    _run_search(client, "date_from", date(2026, 1, 1))

    assert _sent(client, "date_from") == [(1, date(2026, 1, 1)), (1, "2026-01-01")]


@patch("api_client.client.PyMISP")
def test_timestamp_filter_has_no_fallback(mock_pymisp) -> None:
    """Other filters (timestamp, publish_timestamp) send the datetime once."""
    client = _mocked_client(mock_pymisp, [[]])

    _run_search(client, "timestamp", _START)

    assert _sent(client, "timestamp") == [(1, _START)]
    client._logger.warning.assert_not_called()


@pytest.mark.filterwarnings("ignore::UserWarning")
def test_date_from_fallback_on_the_wire() -> None:
    """What goes over HTTP: a Unix timestamp first, then "from": "2026-01-01"."""
    base_url = "https://misp.local"
    bodies = []

    def rest_search(request):
        bodies.append(json.loads(request.body))
        # Answer the date string only, as the older MISP versions do.
        matched = bodies[-1].get("from") == "2026-01-01" and bodies[-1]["page"] == 1
        return 200, {}, json.dumps(_PAGE if matched else [])

    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _add_pymisp_init_mocks(rsps, base_url)
        rsps.add_callback(
            responses.POST, f"{base_url}/events/restSearch", callback=rest_search
        )
        client = MISPClient(url=HttpUrl(base_url), key="k", timeout=1)

        _run_search(client, "date_from", _START)

    assert [(b["page"], b["from"]) for b in bodies] == [
        (1, _START.timestamp()),
        (1, "2026-01-01"),
        (2, "2026-01-01"),
    ]


@patch("api_client.client.urllib3.disable_warnings")
@patch("api_client.client.PyMISP")
def test_insecure_request_warning_is_silenced_when_ssl_verify_is_off(
    mock_pymisp, mock_disable_warnings
) -> None:
    client = MISPClient(
        url=HttpUrl("https://misp.local"), key="k", timeout=1, verify_ssl=False
    )
    client._client  # connect

    mock_disable_warnings.assert_called_once_with(
        urllib3.exceptions.InsecureRequestWarning
    )
    assert mock_pymisp.call_args.kwargs["ssl"] is False


@patch("api_client.client.urllib3.disable_warnings")
@patch("api_client.client.PyMISP")
def test_insecure_request_warning_is_kept_when_ssl_verify_is_on(
    mock_pymisp, mock_disable_warnings
) -> None:
    client = MISPClient(
        url=HttpUrl("https://misp.local"), key="k", timeout=1, verify_ssl=True
    )
    client._client  # connect

    mock_disable_warnings.assert_not_called()
    assert mock_pymisp.call_args.kwargs["ssl"] is True


# ---------------------------------------------------------------------------
# Connection to MISP: created on first use, failures mapped to standard errors
# ---------------------------------------------------------------------------


@patch("api_client.client.PyMISP")
def test_client_connects_to_misp_on_first_use_only(mock_pymisp) -> None:
    """Creating the client sends no request: a run can report a failure."""
    client = MISPClient(url=HttpUrl("https://misp.local"), key="k", timeout=1)

    mock_pymisp.assert_not_called()

    client._client
    client._client

    mock_pymisp.assert_called_once()
    assert mock_pymisp.call_args.kwargs["timeout"] == 1


def _connection_error(message: str, context: BaseException) -> PyMISPError:
    """A PyMISPError raised while handling `context`, as PyMISP.__init__ does."""
    try:
        raise context
    except BaseException:
        try:
            raise PyMISPError(message)
        except PyMISPError as err:
            return err


@pytest.mark.parametrize(
    ("pymisp_error", "expected_error"),
    [
        (
            PyMISPError(
                "Unable to get the user settings: (403, {'name': "
                "'Authentication failed. Please make sure you pass the API key "
                "of an API enabled user along in the Authorization header.'})"
            ),
            ProviderApiAuthenticationError,
        ),
        (
            PyMISPError("Unable to get the user settings: (401, {'name': 'x'})"),
            ProviderApiAuthenticationError,
        ),
        (
            PyMISPError("Unable to get the user settings: (404, {'name': 'x'})"),
            ProviderApiNotFoundError,
        ),
        (MISPServerError("Error code 500:\nInternal error"), ProviderApiServerError),
        (MISPServerError("Error code 502:\n<html>"), ProviderApiServerError),
        (
            _connection_error(
                "Unable to connect to MISP (https://misp.local).",
                requests.exceptions.ConnectionError("Name or service not known"),
            ),
            ProviderApiConnectionError,
        ),
        (
            _connection_error(
                "Unable to connect to MISP (https://misp.local).",
                requests.exceptions.SSLError("certificate verify failed"),
            ),
            ProviderApiConnectionError,
        ),
        (
            _connection_error(
                "Unable to connect to MISP (https://misp.local).",
                requests.exceptions.ConnectTimeout("timed out"),
            ),
            ProviderApiTimeoutError,
        ),
        (
            PyMISPUnexpectedResponse("A dict was expected, got a string: <html>"),
            ProviderApiInvalidResponseError,
        ),
        (
            PyMISPError("Unexpected error when initializing the connection: x"),
            ProviderApiUnknownError,
        ),
    ],
)
@patch("api_client.client.PyMISP")
def test_connection_failure_is_raised_as_the_matching_standard_error(
    mock_pymisp, pymisp_error, expected_error
) -> None:
    mock_pymisp.side_effect = pymisp_error
    client = MISPClient(url=HttpUrl("https://misp.local"), key="k", timeout=1)

    with pytest.raises(expected_error) as exc_info:
        client._client

    assert exc_info.value.__cause__ is pymisp_error
    assert str(exc_info.value).startswith("Connecting to MISP failed")


@patch("api_client.client.PyMISP")
def test_connection_is_tried_again_on_next_use_after_a_failure(mock_pymisp) -> None:
    mock_pymisp.side_effect = [MISPServerError("Error code 500:\n"), MagicMock()]
    client = MISPClient(url=HttpUrl("https://misp.local"), key="k", timeout=1)

    with pytest.raises(ProviderApiServerError):
        client._client
    client._client

    assert mock_pymisp.call_count == 2


def test_rejected_api_key_on_the_wire() -> None:
    """MISP answers 403 to a rejected key: reported as api.authentication."""
    base_url = "https://misp.local"
    forbidden = {
        "name": "Authentication failed. Please make sure you pass the API key of "
        "an API enabled user along in the Authorization header.",
        "message": "Authentication failed.",
        "url": "/users/view/me",
    }
    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        for path in ("servers/getVersion", "servers/getPyMISPVersion.json"):
            rsps.add(responses.GET, f"{base_url}/{path}", json=forbidden, status=403)
        rsps.add(responses.GET, f"{base_url}/users/view/me", json=forbidden, status=403)
        client = MISPClient(url=HttpUrl(base_url), key="bad-key", timeout=1)

        with pytest.raises(ProviderApiAuthenticationError) as exc_info:
            _run_search(client, "timestamp", _START)

    assert exc_info.value.criticity == Criticity.CRITICAL
    assert "HTTP 403" in str(exc_info.value)
    assert "MISP_KEY" in str(exc_info.value)
    assert "bad-key" not in str(exc_info.value)


@patch("api_client.client.time")
def test_unreachable_instance_on_the_wire(mock_time) -> None:
    """Nothing listens on the port: reported as api.connection, not retried."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    client = MISPClient(url=HttpUrl(f"http://127.0.0.1:{port}"), key="k", timeout=1)

    with pytest.raises(ProviderApiConnectionError) as exc_info:
        _run_search(client, "timestamp", _START)

    assert exc_info.value.criticity == Criticity.ERROR
    mock_time.sleep.assert_not_called()


# ---------------------------------------------------------------------------
# Page fetch: MISP errors mapped to standard errors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status_code", "message", "expected_error"),
    [
        (401, {"name": "Unauthorized"}, ProviderApiAuthenticationError),
        (
            403,
            {"name": "Authentication failed. Please make sure you pass the API key."},
            ProviderApiAuthenticationError,
        ),
        (
            403,
            {"name": "You do not have permission to use this functionality."},
            ProviderApiAuthorizationError,
        ),
        (404, {"name": "Not Found"}, ProviderApiNotFoundError),
        (429, {"name": "Too Many Requests"}, ProviderApiRateLimitError),
        (400, {"name": "Invalid parameter"}, ProviderApiUnknownError),
    ],
)
@patch("api_client.client.PyMISP")
def test_search_error_answer_is_raised_as_the_matching_standard_error(
    mock_pymisp, status_code, message, expected_error
) -> None:
    client = _mocked_client(mock_pymisp, [{"errors": (status_code, message)}])

    with pytest.raises(expected_error) as exc_info:
        _run_search(client, "timestamp", _START)

    assert f"HTTP {status_code}" in str(exc_info.value)
    assert str(exc_info.value).startswith("Fetching page 1 of MISP events failed")


@patch("api_client.client.PyMISP")
def test_refused_filter_points_to_the_filter_settings(mock_pymisp) -> None:
    client = _mocked_client(mock_pymisp, [{"errors": (400, {"name": "Bad date"})}])

    with pytest.raises(ProviderApiUnknownError, match="filter settings"):
        _run_search(client, "timestamp", _START)


@pytest.mark.parametrize(
    ("answer", "expected_error"),
    [
        ({"errors": "The response is empty."}, ProviderApiInvalidResponseError),
        ({"unexpected": "dict"}, ProviderApiInvalidResponseError),
        ("<html>maintenance</html>", ProviderApiInvalidResponseError),
        (MISPServerError("Error code 500:\nboom"), ProviderApiServerError),
        (
            PyMISPUnexpectedResponse("Unexpected response"),
            ProviderApiInvalidResponseError,
        ),
        (requests.exceptions.InvalidURL("bad url"), ProviderApiUnknownError),
    ],
)
@patch("api_client.client.PyMISP")
def test_unexpected_search_answer_is_raised_as_a_standard_error(
    mock_pymisp, answer, expected_error
) -> None:
    client = _mocked_client(mock_pymisp, [answer])

    with pytest.raises(expected_error):
        _run_search(client, "timestamp", _START)


# ---------------------------------------------------------------------------
# Page fetch: transient transport errors retried with backoff
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "transient_error",
    [
        requests.exceptions.ChunkedEncodingError("Response ended prematurely"),
        requests.exceptions.ReadTimeout("Read timed out"),
        requests.exceptions.ConnectionError("Connection reset by peer"),
    ],
)
@patch("api_client.client.time")
@patch("api_client.client.PyMISP")
def test_transient_page_fetch_error_is_retried(
    mock_pymisp, mock_time, transient_error, error_store
) -> None:
    """A cut off response or a timeout no longer ends the run: the page is
    fetched again, with an exponential backoff."""
    page = [_valid_event("1")]
    client = _mocked_client(mock_pymisp, [transient_error, transient_error, page, []])

    events = _run_search_events(client)

    assert [event.Event.id for event in events] == ["1"]
    assert [c.args[0] for c in mock_time.sleep.call_args_list] == [1.0, 2.0]
    assert [c.kwargs["page"] for c in client._client.search.call_args_list] == [
        1,
        1,
        1,
        2,
    ]
    assert client._logger.warning.call_count == 2
    assert error_store.get_errors() == []


@pytest.mark.parametrize(
    ("transient_error", "expected_error"),
    [
        (
            requests.exceptions.ChunkedEncodingError("Response ended prematurely"),
            ProviderApiConnectionError,
        ),
        (requests.exceptions.ReadTimeout("Read timed out"), ProviderApiTimeoutError),
        (
            requests.exceptions.ConnectionError("Connection reset by peer"),
            ProviderApiConnectionError,
        ),
    ],
)
@patch("api_client.client.time")
@patch("api_client.client.PyMISP")
def test_page_fetch_fails_once_retries_are_exhausted(
    mock_pymisp, mock_time, transient_error, expected_error
) -> None:
    client = _mocked_client(mock_pymisp, [transient_error] * 4)

    with pytest.raises(expected_error) as exc_info:
        _run_search(client, "timestamp", _START)

    assert exc_info.value.__cause__ is transient_error
    assert exc_info.value.criticity == Criticity.ERROR
    assert client._client.search.call_count == 4
    assert [c.args[0] for c in mock_time.sleep.call_args_list] == [1.0, 2.0, 4.0]


@patch("api_client.client.time")
@patch("api_client.client.PyMISP")
def test_ssl_error_is_not_retried(mock_pymisp, mock_time) -> None:
    ssl_error = requests.exceptions.SSLError("certificate verify failed")
    client = _mocked_client(mock_pymisp, [ssl_error])

    with pytest.raises(ProviderApiConnectionError):
        _run_search(client, "timestamp", _START)

    mock_time.sleep.assert_not_called()
    assert client._client.search.call_count == 1


@patch("api_client.client.time")
@patch("api_client.client.PyMISP")
def test_page_fetch_retries_follow_the_retry_setting(mock_pymisp, mock_time) -> None:
    mock_pymisp.return_value.search.side_effect = [
        requests.exceptions.ReadTimeout("Read timed out")
    ] * 2
    client = MISPClient(
        url=HttpUrl("https://misp.local"),
        key="k",
        timeout=1,
        retry=1,
        backoff=timedelta(seconds=5),
        logger=MagicMock(),
    )

    with pytest.raises(ProviderApiTimeoutError):
        _run_search(client, "timestamp", _START)

    assert [c.args[0] for c in mock_time.sleep.call_args_list] == [5.0]


@patch("api_client.client.time")
def test_response_cut_off_on_the_wire_is_retried(mock_time) -> None:
    """A restSearch response cut off mid-body is fetched again through PyMISP."""
    base_url = "https://misp.local"
    answers = iter(
        [
            requests.exceptions.ChunkedEncodingError(
                "Connection broken: IncompleteRead(10 bytes read, 90 more expected)"
            ),
            (200, {}, json.dumps([_valid_event("7")])),
            (200, {}, "[]"),
        ]
    )

    def rest_search(request):
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    with responses.RequestsMock(assert_all_requests_are_fired=False) as rsps:
        _add_pymisp_init_mocks(rsps, base_url)
        rsps.add_callback(
            responses.POST, f"{base_url}/events/restSearch", callback=rest_search
        )
        client = MISPClient(url=HttpUrl(base_url), key="k", timeout=1)

        events = _run_search_events(client)

    assert [event.Event.id for event in events] == ["7"]
    mock_time.sleep.assert_called_once_with(1.0)


def test_retry_strategy_leaves_transport_errors_to_the_page_retry() -> None:
    """urllib3 only retries the 429/5xx answers: a transport error is retried
    once, around the page fetch, and keeps its requests exception type."""
    client = MISPClient(url=HttpUrl("https://misp.local"), key="k", timeout=1)
    retry = client._http_adapter.max_retries

    assert retry.total == 3
    assert retry.connect == 0
    assert retry.read is False
    assert retry.other is False
    assert set(retry.status_forcelist) == {429, 500, 502, 503, 504}


# ---------------------------------------------------------------------------
# Malformed events: skipped, recorded as data.conversion warnings
# ---------------------------------------------------------------------------


@patch("api_client.client.PyMISP")
def test_malformed_event_is_skipped_and_recorded(mock_pymisp, error_store) -> None:
    page = [
        _valid_event("1"),
        {"Event": {"id": "2", "Attribute": "not a list"}},
        _valid_event("3"),
        "garbage",
    ]
    client = _mocked_client(mock_pymisp, [page, []])

    events = _run_search_events(client)

    assert [event.Event.id for event in events] == ["1", "3"]
    errors = error_store.get_errors()
    assert [type(error) for error in errors] == [DataConversionError] * 2
    assert all(error.criticity == Criticity.WARNING for error in errors)
    assert "MISP event 2 is malformed" in str(errors[0])
    assert "MISP event unknown is malformed" in str(errors[1])
    assert client._logger.warning.call_count == 2


def test_every_raised_error_is_a_provider_api_error() -> None:
    """The connector catches ProviderApiError: every mapping must derive from it."""
    for error_class in (
        ProviderApiAuthenticationError,
        ProviderApiAuthorizationError,
        ProviderApiConnectionError,
        ProviderApiInvalidResponseError,
        ProviderApiNotFoundError,
        ProviderApiRateLimitError,
        ProviderApiServerError,
        ProviderApiTimeoutError,
        ProviderApiUnknownError,
    ):
        assert issubclass(error_class, ProviderApiError)


def _valid_event(event_id: str) -> dict:
    """A restSearch item that the event model accepts."""
    return {
        "Event": {
            "id": event_id,
            "uuid": f"00000000-0000-0000-0000-{event_id.zfill(12)}",
            "info": f"Event {event_id}",
            "date": "2026-01-01",
            "timestamp": "1767225600",
            "Orgc": {"name": "Org"},
        }
    }


def _run_search_events(client: MISPClient) -> list:
    return list(
        client.search_events(
            date_field_filter="timestamp",
            date_value_filter=_START,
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
