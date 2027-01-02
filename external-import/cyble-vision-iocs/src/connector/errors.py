"""Turn client errors into the SDK's standard connector errors.

Creating a ``ConnectorError`` records it for the run, and OpenCTI shows it on
the connector, even when the run then carries on: a failed fetch is reported
while the slices already imported keep their checkpoint.
"""

from __future__ import annotations

import requests
from connectors_sdk import (
    ApiClientError,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiError,
    ProviderApiInvalidResponseError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)
from connectors_sdk.client.exceptions import (
    ApiForbiddenError,
    ApiRateLimitError,
    ApiServerError,
    ApiUnauthorizedError,
)
from cyble_client import InvalidResponseError

_BY_CLIENT_ERROR: list[tuple[type[ApiClientError], type[ProviderApiError]]] = [
    (ApiUnauthorizedError, ProviderApiAuthenticationError),
    (ApiForbiddenError, ProviderApiAuthorizationError),
    (ApiRateLimitError, ProviderApiRateLimitError),
    (ApiServerError, ProviderApiServerError),
    (InvalidResponseError, ProviderApiInvalidResponseError),
]


def provider_error(err: ApiClientError, message: str) -> ProviderApiError:
    """The standard error for a failed Cyble Vision call, recorded for the run."""
    error_class: type[ProviderApiError] = ProviderApiUnknownError
    for client_error, provider_class in _BY_CLIENT_ERROR:
        if isinstance(err, client_error):
            error_class = provider_class
            break
    else:
        if isinstance(err.__cause__, requests.Timeout):
            error_class = ProviderApiTimeoutError
        elif isinstance(err.__cause__, OSError):
            error_class = ProviderApiConnectionError
    error = error_class(f"{message}: {err}")
    error.__cause__ = err
    return error
