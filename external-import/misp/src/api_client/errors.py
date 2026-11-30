"""Conversion of the MISP client failures into standard connector errors.

PyMISP and requests raise their own exceptions, and PyMISP returns some
failures as `{"errors": (status code, message)}` instead of raising. These
helpers turn them into the `ProviderApiError` of connectors-sdk matching the
failure, with a message telling the user what to check.
"""

import re
from typing import Any

import requests
from connectors_sdk import (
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
from pymisp import PyMISPError
from pymisp.exceptions import PyMISPEmptyResponse, PyMISPUnexpectedResponse

# Errors of a page fetch that the next attempt may not hit: a response cut off
# mid-body (ChunkedEncodingError, from urllib3's IncompleteRead), a read timeout
# and a connection failure. An SSLError is a ConnectionError too, but retrying
# it would fail the same way, so it is not retried.
TRANSIENT_REQUEST_ERRORS = (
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


def truncate(detail: Any) -> str:
    """Return `detail` as a string, cut to keep error messages short."""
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


def error_for_status(
    status_code: int, detail: Any, action: str, connecting: bool
) -> ProviderApiError:
    """Build the standard error matching an HTTP status code answered by MISP."""
    reason = f"{action} failed: MISP answered HTTP {status_code}: {truncate(detail)}"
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


def to_provider_api_error(
    error: Exception, action: str, connecting: bool = False
) -> ProviderApiError:
    """Convert a PyMISP or requests failure into the matching standard error."""
    if request_error := _request_error_in_chain(error):
        if isinstance(request_error, requests.exceptions.Timeout):
            return ProviderApiTimeoutError(
                f"{action} failed: the request to MISP timed out "
                f"(MISP_REQUEST_TIMEOUT): {truncate(request_error)}"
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
                f"response off: {truncate(request_error)}"
            )
        return ProviderApiUnknownError(f"{action} failed: {truncate(request_error)}")
    if isinstance(error, (PyMISPUnexpectedResponse, PyMISPEmptyResponse)):
        return ProviderApiInvalidResponseError(
            f"{action} failed: unexpected response from MISP: {truncate(error)}"
        )
    if isinstance(error, PyMISPError) and (
        status_code := _status_code_in_message(error)
    ):
        return error_for_status(status_code, error, action, connecting)
    return ProviderApiUnknownError(f"{action} failed: {truncate(error)}")
