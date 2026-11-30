import logging
import re
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Generator

import requests
import urllib3
from api_client.models import EventRestSearchListItem
from connectors_sdk import (
    DataConversionError,
    ErrorStore,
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
from pydantic import HttpUrl, ValidationError
from pymisp import PyMISP, PyMISPError
from pymisp.exceptions import PyMISPEmptyResponse, PyMISPUnexpectedResponse
from requests.adapters import HTTPAdapter, Retry

_default_logger = logging.getLogger(__name__)

LOG_PREFIX = "[MISPClient]"

# Errors of a page fetch that the next attempt may not hit: a response cut off
# mid-body (ChunkedEncodingError, from urllib3's IncompleteRead), a read timeout
# and a connection failure. An SSLError is a ConnectionError too, but retrying
# it would fail the same way, so it is not retried.
_TRANSIENT_REQUEST_ERRORS = (
    requests.exceptions.ChunkedEncodingError,
    requests.exceptions.ReadTimeout,
    requests.exceptions.ConnectionError,
)

# PyMISP puts the HTTP status code of a failed answer in its error message only:
# - "Unable to get the user settings: (403, {...})" when the connection check
#   fails with a 4xx answer (MISP answers 403 to a rejected API key),
# - "Error code 404:\n..." for a 4xx answer whose body is not JSON,
# - "Error code 500:\n..." for any 5xx answer.
_STATUS_CODE_PATTERNS = (
    re.compile(r"^Unable to get the user settings: \((\d{3}),"),
    re.compile(r"^Error code (\d{3})"),
)

# Long enough to keep the reason of a failure, short enough for the platform.
_MAX_DETAIL_LENGTH = 300


def _truncate(detail: Any) -> str:
    text = str(detail)
    if len(text) <= _MAX_DETAIL_LENGTH:
        return text
    return f"{text[:_MAX_DETAIL_LENGTH]}..."


def _request_error_in_chain(
    error: BaseException,
) -> requests.exceptions.RequestException | None:
    """Return the requests error that caused `error`, if any.

    PyMISP wraps the failures of its connection checks in a PyMISPError raised
    inside its `except` block: the requests error is the implicit context.
    """
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        if isinstance(current, requests.exceptions.RequestException):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


def _status_code_in_message(error: PyMISPError) -> int | None:
    message = str(error)
    for pattern in _STATUS_CODE_PATTERNS:
        if match := pattern.match(message):
            return int(match.group(1))
    return None


def _error_for_status(
    status_code: int, detail: Any, action: str, connecting: bool
) -> ProviderApiError:
    """Build the standard error matching an HTTP status code answered by MISP."""
    reason = f"{action} failed: MISP answered HTTP {status_code}: {_truncate(detail)}"
    if status_code == 401:
        return ProviderApiAuthenticationError(f"{reason}. Check MISP_KEY.")
    if status_code == 403:
        # MISP answers 403 "Authentication failed" to a rejected API key. A
        # valid key can always read its own user, so a 403 while connecting
        # always means that the key is rejected.
        if connecting or "authentication" in str(detail).lower():
            return ProviderApiAuthenticationError(f"{reason}. Check MISP_KEY.")
        return ProviderApiAuthorizationError(
            f"{reason}. Check the permissions of the MISP user."
        )
    if status_code == 404:
        return ProviderApiNotFoundError(f"{reason}. Check MISP_URL.")
    if status_code == 429:
        return ProviderApiRateLimitError(reason)
    if status_code >= 500:
        return ProviderApiServerError(reason)
    # Any other 4xx: MISP refused the request, typically a filter it does not
    # accept.
    return ProviderApiUnknownError(
        f"{reason}. Check the MISP_* filter settings of the connector."
    )


def _to_provider_api_error(
    error: Exception, action: str, connecting: bool = False
) -> ProviderApiError:
    """Convert a PyMISP or requests failure into the matching standard error."""
    if request_error := _request_error_in_chain(error):
        if isinstance(request_error, requests.exceptions.Timeout):
            return ProviderApiTimeoutError(
                f"{action} failed: the request to MISP timed out "
                f"(MISP_REQUEST_TIMEOUT): {_truncate(request_error)}"
            )
        if isinstance(
            request_error,
            (
                requests.exceptions.ConnectionError,
                requests.exceptions.ChunkedEncodingError,
            ),
        ):
            return ProviderApiConnectionError(
                f"{action} failed: the MISP instance is unreachable or cut the "
                f"response off: {_truncate(request_error)}"
            )
        return ProviderApiUnknownError(f"{action} failed: {_truncate(request_error)}")
    if isinstance(error, (PyMISPUnexpectedResponse, PyMISPEmptyResponse)):
        return ProviderApiInvalidResponseError(
            f"{action} failed: unexpected response from MISP: {_truncate(error)}"
        )
    if isinstance(error, PyMISPError) and (
        status_code := _status_code_in_message(error)
    ):
        return _error_for_status(status_code, error, action, connecting)
    return ProviderApiUnknownError(f"{action} failed: {_truncate(error)}")


class MISPClient:
    """Wrapper of PyMISP client.

    Every failure to reach MISP or to fetch events is raised as a standard
    `ProviderApiError` of connectors-sdk. A malformed event is skipped and
    recorded in the `ErrorStore` as a `DataConversionError`.
    """

    def __init__(
        self,
        url: HttpUrl,
        key: str,
        timeout: float | None,
        verify_ssl: bool = False,
        certificate: str | None = None,
        retry: int = 3,
        backoff: timedelta = timedelta(seconds=1),
        logger: Any = None,
    ):
        """Prepare a PyMISP instance, created on first use.

        PyMISP checks the URL and the API key when it is created. Creating it
        on first use, inside a connector run, lets that run report an
        unreachable instance or a rejected API key to OpenCTI, instead of
        stopping the connector at startup.

        Args:
            url: URL of the MISP instance.
            key: MISP API key.
            timeout: Timeout of each request, in seconds. None means no timeout.
            verify_ssl: Whether to verify the certificate of the MISP instance.
            certificate: Path to a client certificate.
            retry: How many times a failed request is retried: on a 429 or 5xx
                answer (HTTPS only, by urllib3), and on a transient transport
                error while fetching a page of events.
            backoff: Base delay of the exponential backoff between retries.
            logger: Any logger with debug, info and warning methods, e.g. the
                connector helper's connector_logger.
        """
        self._logger = logger or _default_logger
        self._url = str(url)
        self._key = key
        self._timeout = timeout
        self._verify_ssl = verify_ssl
        self._certificate = certificate
        self._retry = retry
        self._backoff = backoff
        self._pymisp: PyMISP | None = None
        # Which `date_from` value MISP answered last: False for the datetime
        # (PyMISP sends a Unix timestamp), True for the YYYY-MM-DD string.
        # Remembered for the next runs, so the format that works is tried first.
        self._date_from_as_date_string = False
        # Whether either `date_from` format has ever returned events on this
        # client. Until it has, an empty first page in both formats is a
        # warning (the instance may accept neither); after that, it only means
        # nothing is new and is logged at info level.
        self._date_from_ever_answered = False

        # urllib3 retries the 429 and 5xx answers only. Transport errors are
        # retried around the page fetch (see `_search_page`), which also covers
        # an `http://` URL (PyMISP mounts this adapter on `https://` only) and a
        # response cut off while its body is read, after urllib3 returned it.
        # `connect=0` (not False) makes requests raise its own ConnectionError,
        # `read=False` its own ReadTimeout.
        retry_strategy = Retry(
            total=retry,
            connect=0,
            read=False,
            other=False,
            backoff_factor=backoff.total_seconds(),
            allowed_methods=None,  # allow retry on any verb
            status_forcelist=[429, 500, 502, 503, 504],
            respect_retry_after_header=True,
            raise_on_status=False,  # let PyMISP handle the response
        )
        self._http_adapter = HTTPAdapter(max_retries=retry_strategy)

        if not verify_ssl:
            # Certificate verification was turned off on purpose: urllib3 would
            # otherwise emit an InsecureRequestWarning on every request, through
            # warnings.warn() to stderr, bypassing CONNECTOR_LOG_LEVEL.
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    @property
    def _client(self) -> PyMISP:
        """The PyMISP instance, connected to MISP on first use.

        Raises:
            ProviderApiError: If the MISP instance cannot be reached or rejects
                the API key. The next access tries again.
        """
        if self._pymisp is None:
            self._pymisp = self._connect()
        return self._pymisp

    def _connect(self) -> PyMISP:
        try:
            return PyMISP(
                url=self._url,
                key=self._key,
                cert=self._certificate,
                ssl=self._verify_ssl,
                debug=False,
                tool="OpenCTI MISP connector",
                https_adapter=self._http_adapter,
                timeout=self._timeout,
            )
        except (PyMISPError, requests.exceptions.RequestException) as err:
            raise _to_provider_api_error(
                err, "Connecting to MISP", connecting=True
            ) from err

    def _sanitize_user_id_in_tags(self, obj):
        """
        Recursively replace boolean user_id values with the string "unknown".
        Works for structures where Tag objects can appear under Event.Tag,
        Attribute.Tag, Object.Attribute.Tag, etc.
        """
        if isinstance(obj, dict):
            if "user_id" in obj and isinstance(obj["user_id"], bool):
                obj["user_id"] = "unknown"
            for v in obj.values():
                self._sanitize_user_id_in_tags(v)
        elif isinstance(obj, list):
            for it in obj:
                self._sanitize_user_id_in_tags(it)

    @staticmethod
    def _to_utc_date_string(value: date) -> str:
        """Format a date or a datetime (converted to UTC first) as YYYY-MM-DD."""
        if isinstance(value, datetime):
            value = value.astimezone(timezone.utc)
        return value.strftime("%Y-%m-%d")

    def _search_page(self, page: int, **search_params: Any) -> list[dict[str, Any]]:
        """Fetch one page of events.

        A transient transport error is retried up to `retry` times, with an
        exponential backoff.

        Raises:
            ProviderApiError: If the page cannot be fetched, once the retries
                are exhausted, or if MISP refuses the request.
        """
        client = self._client
        action = f"Fetching page {page} of MISP events"
        attempt = 0
        while True:
            try:
                results = client.search(page=page, **search_params)
                break
            except _TRANSIENT_REQUEST_ERRORS as err:
                if (
                    isinstance(err, requests.exceptions.SSLError)
                    or attempt >= self._retry
                ):
                    raise _to_provider_api_error(err, action) from err
                delay = self._backoff.total_seconds() * 2**attempt
                attempt += 1
                self._logger.warning(
                    "MISP page fetch failed, retrying",
                    {
                        "prefix": LOG_PREFIX,
                        "page": page,
                        "attempt": attempt,
                        "max_retries": self._retry,
                        "retry_in_seconds": delay,
                        "error": str(err),
                    },
                )
                time.sleep(delay)
            except (PyMISPError, requests.exceptions.RequestException) as err:
                raise _to_provider_api_error(err, action) from err

        if isinstance(results, dict) and results.get("errors"):
            errors = results["errors"]
            # PyMISP returns (status code, message) for a 4xx answer with a
            # JSON body, and a plain message for an empty answer.
            if isinstance(errors, (list, tuple)) and len(errors) == 2:
                status_code, error_message = errors
                raise _error_for_status(
                    int(status_code), error_message, action, connecting=False
                )
            raise ProviderApiInvalidResponseError(
                f"{action} failed: unexpected response from MISP: {_truncate(errors)}"
            )
        if not isinstance(results, list):
            raise ProviderApiInvalidResponseError(
                f"{action} failed: MISP did not return a list of events: "
                f"{_truncate(results)}"
            )
        return results

    def _parse_event(self, result: Any) -> EventRestSearchListItem | None:
        """Parse one event of a page, or skip it if it is malformed.

        A malformed event is logged and recorded in the `ErrorStore` as a
        `DataConversionError`, and the run continues with the next one.
        """
        try:
            self._sanitize_user_id_in_tags(result)
            return EventRestSearchListItem(**result)
        except (ValidationError, TypeError) as err:
            event_id = (
                (result.get("Event") or {}).get("id", "unknown")
                if isinstance(result, dict)
                else "unknown"
            )
            error = DataConversionError(
                f"MISP event {event_id} is malformed and was skipped: "
                f"{_truncate(err)}"
            )
            ErrorStore().record_error(error)
            self._logger.warning(
                "MISP event is malformed, skipping it",
                {"prefix": LOG_PREFIX, "event_id": event_id, "error": str(err)},
            )
            return None

    def search_events(
        self,
        date_field_filter: str,
        date_value_filter: datetime,
        datetime_attribute: str,
        keyword: str,
        included_tags: list,
        excluded_tags: list,
        included_org_creators: list,
        excluded_org_creators: list,
        enforce_warning_list: bool,
        with_attachments: bool,
        limit: int,
        page: int = 1,
    ) -> Generator[EventRestSearchListItem, None, None]:
        """
        Search for events in MISP with the given parameters.

        Raises:
            ProviderApiError: If MISP cannot be reached, rejects the API key or
                the request, or a page cannot be fetched.
        """
        current_page = page
        is_date_from = date_field_filter == "date_from"

        # `date_from` (MISP `from`): PyMISP turns a datetime into a Unix
        # timestamp. Whether MISP accepts it depends on the MISP version: some
        # versions return events for it, others return [] without error and
        # only match a YYYY-MM-DD date. So the first page is tried with each
        # format until one returns events, and the following pages keep that
        # format, so the format never changes in the middle of a pagination.
        candidates = [date_value_filter]
        if is_date_from:
            candidates.append(self._to_utc_date_string(date_value_filter))
            if self._date_from_as_date_string:
                candidates.reverse()
        order = "Event.id ASC" if is_date_from else f"Event.{datetime_attribute} ASC"
        date_value = None

        tags_query = self._client.build_complex_query(
            or_parameters=included_tags,
            not_parameters=excluded_tags,
        )
        org_creators_query = self._client.build_complex_query(
            or_parameters=included_org_creators,
            not_parameters=excluded_org_creators,
        )

        def search_page(value):
            self._logger.debug(
                f"MISP restSearch page {current_page}: "
                f"{date_field_filter}={value!r} ({type(value).__name__})"
            )
            return self._search_page(
                page=current_page,
                controller="events",
                return_format="json",
                value=keyword,
                searchall=True if keyword else None,
                tags=tags_query or None,
                org=org_creators_query or None,
                enforce_warninglist=enforce_warning_list,
                with_attachments=with_attachments,
                limit=limit,
                # Undocumented parameter to sort the results by the given attribute
                # https://www.circl.lu/doc/misp/automation/#:~:text=Example-,Search,-Events%20management
                order=order,
                **{date_field_filter: value},
            )

        while True:
            if date_value is None:
                # First page: try each candidate until one returns events.
                results = []
                for candidate in candidates:
                    results = search_page(candidate)
                    if len(results) > 0:
                        date_value = candidate
                        if is_date_from:
                            self._date_from_as_date_string = isinstance(candidate, str)
                            self._date_from_ever_answered = True
                        break
                if len(results) == 0:
                    if is_date_from and self._date_from_ever_answered:
                        self._logger.info(
                            f"MISP returned no new event for date_from "
                            f"{date_value_filter!r}."
                        )
                    elif is_date_from:
                        self._logger.warning(
                            f"MISP returned no event for date_from "
                            f"{date_value_filter!r}, sent both as a Unix "
                            f"timestamp and as "
                            f"{self._to_utc_date_string(date_value_filter)!r}, "
                            f"and neither format has returned events yet. "
                            f"Either nothing is new, or this MISP instance "
                            f"accepts neither format."
                        )
                    break
            else:
                results = search_page(date_value)

            # Break if no more result
            if len(results) == 0:
                break

            for result in results:
                event = self._parse_event(result)
                if event is not None:
                    yield event

            current_page += 1
