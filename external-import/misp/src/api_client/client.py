import logging
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any, Generator

import requests
import urllib3
from api_client.models import EventRestSearchListItem
from connectors_sdk import (
    ConnectorError,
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
from pydantic import HttpUrl, ValidationError
from pymisp import MISPServerError, PyMISP, PyMISPError, PyMISPUnexpectedResponse
from requests.adapters import HTTPAdapter, Retry

_default_logger = logging.getLogger(__name__)

# Page fetch errors worth retrying: a response cut off mid-body, a read timeout
# or a dropped connection. An SSL error is a ConnectionError too, but retrying
# it does not help.
_TRANSIENT_ERRORS = (
    requests.exceptions.ChunkedEncodingError,
    requests.exceptions.ReadTimeout,
    requests.exceptions.ConnectionError,
)

# HTTP status of an error answered by MISP, and the matching standard error
_ERROR_BY_STATUS_CODE: dict[int, type[ConnectorError]] = {
    401: ProviderApiAuthenticationError,
    403: ProviderApiAuthorizationError,
    404: ProviderApiNotFoundError,
    429: ProviderApiRateLimitError,
}


def _to_connector_error(err: Exception) -> ConnectorError:
    """Convert a failed MISP request into a standard connector error."""
    if isinstance(err, requests.exceptions.Timeout):
        return ProviderApiTimeoutError(f"MISP did not answer in time: {err}")
    if isinstance(
        err,
        (requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError),
    ):
        return ProviderApiConnectionError(
            f"Cannot reach MISP, check MISP_URL and MISP_SSL_VERIFY: {err}"
        )
    if isinstance(err, MISPServerError):
        return ProviderApiServerError(f"MISP server error: {err}")
    if isinstance(err, PyMISPUnexpectedResponse):
        return ProviderApiInvalidResponseError(f"Unexpected answer from MISP: {err}")
    return ProviderApiUnknownError(f"MISP request failed: {err}")


def _to_response_error(errors: Any) -> ConnectorError:
    """Convert the `errors` of a MISP answer into a standard connector error."""
    # PyMISP sets (status code, message) for a 4xx answer, a string otherwise
    if not isinstance(errors, (tuple, list)) or len(errors) != 2:
        return ProviderApiInvalidResponseError(f"MISP answered an error: {errors}")
    status_code, message = errors
    error_class = _ERROR_BY_STATUS_CODE.get(status_code, ProviderApiUnknownError)
    return error_class(f"MISP rejected the request ({status_code}): {message}")


class MISPClient:
    """Wrapper of PyMISP client."""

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
        """Initialize and wrap a PyMISP instance."""

        self._retry = retry
        self._backoff = backoff

        # Any logger with debug(message), info(message) and warning(message),
        # e.g. the connector helper's connector_logger.
        self._logger = logger or _default_logger
        # Which `date_from` value MISP answered last: False for the datetime
        # (PyMISP sends a Unix timestamp), True for the YYYY-MM-DD string.
        # Remembered for the next runs, so the format that works is tried first.
        self._date_from_as_date_string = False
        # Whether either `date_from` format has ever returned events on this
        # client. Until it has, an empty first page in both formats is a
        # warning (the instance may accept neither); after that, it only means
        # nothing is new and is logged at info level.
        self._date_from_ever_answered = False

        retry_strategy = Retry(
            total=retry,
            backoff_factor=backoff.total_seconds(),
            allowed_methods=None,  # allow retry on any verb
            status_forcelist=[429, 500, 502, 503, 504],
            respect_retry_after_header=True,
            raise_on_status=False,  # let PyMISP handle the response
        )
        http_adapter = HTTPAdapter(max_retries=retry_strategy)

        if not verify_ssl:
            # Certificate verification was turned off on purpose: urllib3 would
            # otherwise emit an InsecureRequestWarning on every request, through
            # warnings.warn() to stderr, bypassing CONNECTOR_LOG_LEVEL.
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        # PyMISP checks the URL and the key when it is created: it is created on
        # first use, inside a run, so that a failure is reported to OpenCTI and
        # tried again on the next run instead of stopping the connector.
        self._pymisp: PyMISP | None = None
        self._pymisp_kwargs = {
            "url": str(url),
            "key": key,
            "cert": certificate,
            "ssl": verify_ssl,
            "debug": False,
            "tool": "OpenCTI MISP connector",
            "https_adapter": http_adapter,
            "timeout": timeout,
        }

    @property
    def _client(self) -> PyMISP:
        """The PyMISP client, connected to MISP on first use."""
        if self._pymisp is None:
            try:
                self._pymisp = PyMISP(**self._pymisp_kwargs)
            except MISPServerError:
                raise
            except PyMISPUnexpectedResponse as err:
                # Not an answer of the MISP API, e.g. an HTML page
                raise ProviderApiInvalidResponseError(
                    f"Unexpected answer from MISP, check MISP_URL: {err}"
                ) from err
            except PyMISPError as err:
                # PyMISP wraps a network failure of its connection check
                if isinstance(err.__context__, requests.exceptions.RequestException):
                    raise _to_connector_error(err.__context__) from err
                # Otherwise MISP refused to return the user of the key. The
                # status is only in the message: it can also be a wrong URL.
                raise ProviderApiAuthenticationError(
                    f"MISP refused the connection, check MISP_KEY and MISP_URL: {err}"
                ) from err
        return self._pymisp

    def _search_with_retry(self, **params: Any) -> Any:
        """Run a restSearch, retried with an exponential backoff on a transient error."""
        for attempt in range(self._retry + 1):
            try:
                return self._client.search(**params)
            except requests.exceptions.SSLError:
                raise
            except _TRANSIENT_ERRORS as err:
                if attempt == self._retry:
                    raise
                delay = self._backoff.total_seconds() * 2**attempt
                self._logger.warning(
                    "MISP request failed, retrying",
                    {
                        "attempt": attempt + 1,
                        "retry_in_seconds": delay,
                        "error": str(err),
                    },
                )
                time.sleep(delay)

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

        while True:
            try:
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
                    results = self._search_with_retry(
                        controller="events",
                        return_format="json",
                        value=keyword,
                        searchall=True if keyword else None,
                        tags=tags_query or None,
                        org=org_creators_query or None,
                        enforce_warninglist=enforce_warning_list,
                        with_attachments=with_attachments,
                        limit=limit,
                        page=current_page,
                        # Undocumented parameter to sort the results by the given attribute
                        # https://www.circl.lu/doc/misp/automation/#:~:text=Example-,Search,-Events%20management
                        order=order,
                        **{date_field_filter: value},
                    )
                    if isinstance(results, dict) and results.get("errors"):
                        raise _to_response_error(results["errors"])
                    # A page of events is a list, possibly empty
                    if not isinstance(results, list):
                        raise ProviderApiInvalidResponseError(
                            f"MISP answered something else than a list of "
                            f"events: {str(results)[:200]}"
                        )
                    return results

                if date_value is None:
                    # First page: try each candidate until one returns events.
                    results = []
                    for candidate in candidates:
                        results = search_page(candidate)
                        if len(results) > 0:
                            date_value = candidate
                            if is_date_from:
                                self._date_from_as_date_string = isinstance(
                                    candidate, str
                                )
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
                    try:
                        self._sanitize_user_id_in_tags(result)
                        yield EventRestSearchListItem(**result)
                    except ValidationError as err:
                        event_id = result.get("Event", {}).get("id", "unknown")
                        ErrorStore().record_error(
                            DataConversionError(
                                f"MISP event {event_id} is malformed, skipped: {err}"
                            )
                        )
                        self._logger.warning(
                            "MISP event is malformed, skipping it",
                            {"event_id": event_id, "error": str(err)},
                        )
                        continue

                current_page += 1
            except (PyMISPError, requests.exceptions.RequestException) as err:
                raise _to_connector_error(err) from err
