"""Map the failures of a risk list run to the standardized connector errors."""

import csv

import requests
from connectors_sdk import (
    ApiClientError,
    ApiForbiddenError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiServerError,
    ApiUnauthorizedError,
    ConnectorError,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    ProviderApiNotFoundError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
    UnknownError,
)

# First match wins, so the most specific classes come first: each Api*Error
# subclasses ApiClientError, and ConnectTimeout is both a Timeout and a
# ConnectionError (it is a timeout).
_ERROR_MAP: tuple[tuple[type[Exception], type[ConnectorError]], ...] = (
    (ApiUnauthorizedError, ProviderApiAuthenticationError),
    (ApiForbiddenError, ProviderApiAuthorizationError),
    (ApiNotFoundError, ProviderApiNotFoundError),
    (ApiRateLimitError, ProviderApiRateLimitError),
    (ApiServerError, ProviderApiServerError),
    (ApiClientError, ProviderApiUnknownError),
    (requests.exceptions.Timeout, ProviderApiTimeoutError),
    (requests.exceptions.ConnectionError, ProviderApiConnectionError),
    (csv.Error, ProviderApiInvalidResponseError),
    # A download cut short, or a body that cannot be decoded
    (requests.exceptions.ChunkedEncodingError, ProviderApiInvalidResponseError),
    (requests.exceptions.ContentDecodingError, ProviderApiInvalidResponseError),
    # The file is not UTF-8
    (UnicodeDecodeError, ProviderApiInvalidResponseError),
)


def to_connector_error(err: Exception) -> ConnectorError:
    """Return the standardized error that reports an exception to OpenCTI.

    The exception is kept as the cause of the returned error. A standardized error
    is returned as it is.
    """
    if isinstance(err, ConnectorError):
        return err
    message = str(err) or type(err).__name__
    error_class = next((cls for exc, cls in _ERROR_MAP if isinstance(err, exc)), None)
    # Anything else, including a local OSError (disk full...), is not the source's fault
    error = (
        error_class(message)
        if error_class
        else UnknownError(f"[{type(err).__name__}] {message}")
    )
    error.__cause__ = err
    return error
