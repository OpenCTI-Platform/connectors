"""HTTP client of the Recorded Future API (``X-RFToken`` authentication)."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

import requests
from connectors_sdk import (
    ApiClientError,
    ApiForbiddenError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiServerError,
    ApiUnauthorizedError,
    BaseClientApi,
    DataNotFoundError,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiError,
    ProviderApiInvalidResponseError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    RateLimit,
)
from pydantic import SecretStr

RECORDED_FUTURE_API_URL = "https://api.recordedfuture.com"
CREDENTIALS_HINT = "check the Recorded Future API token"
LICENCE_HINT = "check that the token's licence includes the module of this endpoint"


class RecordedFutureClient(BaseClientApi):
    """Client of the Recorded Future API, authenticated with an API token.

    The token and an explicit User-Agent are sent on every request. Transient errors
    (408, 429, 5xx) are retried with a backoff by ``BaseClientApi``, for the methods
    ``urllib3`` considers idempotent (``GET``, ``HEAD``): a ``POST`` is not retried.

    The token is never logged or put in an exception message.

    Args:
        token: Recorded Future API token.
        connector_name: Short connector name, used in the User-Agent.
        connector_version: Connector version, used in the User-Agent.
        base_url: API base URL.
        timeout: Request timeout in seconds.
        ssl_verify: Whether to verify SSL certificates.
        max_retries: Retries for transient errors (408, 429, 5xx).
        backoff_factor: Exponential backoff factor between retries.
        rate_limit: Optional proactive rate limit.
    """

    def __init__(
        self,
        *,
        token: SecretStr,
        connector_name: str,
        connector_version: str,
        base_url: str = RECORDED_FUTURE_API_URL,
        timeout: int = 60,
        ssl_verify: bool = True,
        max_retries: int = 3,
        backoff_factor: float = 1.0,
        rate_limit: RateLimit | str | None = None,
    ) -> None:
        """Initialize the client, without any network call."""
        super().__init__(
            base_url,
            timeout=timeout,
            ssl_verify=ssl_verify,
            max_retries=max_retries,
            backoff_factor=backoff_factor,
            rate_limit=rate_limit,
        )
        self._token = token
        self._user_agent = f"OpenCTI-{connector_name}/{connector_version}"

    @property
    def session_headers(self) -> dict[str, str]:
        """Return the API token and the explicit User-Agent, set on every request."""
        return {
            # A trailing newline (docker secret) would make ``requests`` raise a
            # ValueError that echoes the token
            "X-RFToken": self._token.get_secret_value().strip(),
            "User-Agent": self._user_agent,
        }

    @staticmethod
    def _provider_error(
        err: Exception, path: str
    ) -> ProviderApiError | DataNotFoundError:
        """Map a request failure to the provider error OpenCTI should get."""
        if isinstance(err, ApiUnauthorizedError):
            return ProviderApiAuthenticationError(
                f"Recorded Future rejected the token (HTTP 401): {CREDENTIALS_HINT}"
            )
        if isinstance(err, ApiForbiddenError):
            return ProviderApiAuthorizationError(
                f"Recorded Future refused the access (HTTP 403): {CREDENTIALS_HINT}, "
                f"or {LICENCE_HINT}"
            )
        if isinstance(err, ApiNotFoundError):
            return DataNotFoundError(
                f"Recorded Future has no data for {path} (HTTP 404)"
            )
        if isinstance(err, ApiRateLimitError):
            return ProviderApiRateLimitError(
                "Recorded Future throttles the requests (HTTP 429)"
            )
        if isinstance(err, ApiServerError):
            return ProviderApiServerError(
                f"Recorded Future cannot answer (HTTP {err.status_code})"
            )
        if isinstance(err, ApiClientError):
            if err.status_code is not None and err.status_code >= 400:
                return ProviderApiInvalidResponseError(
                    f"Recorded Future rejected the request (HTTP {err.status_code}) "
                    f"for {path}"
                )
            return ProviderApiInvalidResponseError(
                f"Recorded Future returned a body that is not valid JSON for {path}"
            )
        # Below, ``requests`` errors. The order matters: Timeout is a subclass of
        # RequestException (a connect timeout is also a ConnectionError).
        if isinstance(err, requests.exceptions.Timeout):
            return ProviderApiTimeoutError("Recorded Future request timed out")
        return ProviderApiConnectionError(
            "Recorded Future request failed: the API cannot be reached"
        )

    def _call(
        self, method: str, path: str, **kwargs: Any
    ) -> dict[str, Any] | list[Any]:
        """Send one request and return its JSON body, mapping failures to provider errors."""
        try:
            body = self._request(method, path, **kwargs)
        except (ApiClientError, requests.exceptions.RequestException) as err:
            raise self._provider_error(err, path) from err
        if not isinstance(body, (dict, list)):
            raise ProviderApiInvalidResponseError(
                f"Recorded Future returned a body that is not JSON for {path}"
            )
        return body

    def get_json(
        self, path: str, *, params: dict[str, Any] | None = None
    ) -> dict[str, Any] | list[Any]:
        """GET a JSON resource.

        Args:
            path: Endpoint path, e.g. ``/v2/ip/1.2.3.4``.
            params: Query parameters.

        Returns:
            The parsed JSON body, a ``dict`` or a ``list``.

        Raises:
            ProviderApiAuthenticationError: If the token is rejected (401).
            ProviderApiAuthorizationError: If the token lacks access or the licence
                module (403).
            DataNotFoundError: If Recorded Future has no data for the path (404).
            ProviderApiRateLimitError: If the API throttles the requests (429).
            ProviderApiServerError: If the API answers with a 5xx.
            ProviderApiTimeoutError: If the request times out.
            ProviderApiConnectionError: If the API cannot be reached.
            ProviderApiInvalidResponseError: If the API rejects the request with
                another 4xx, or the body is not valid JSON.
        """
        return self._call("GET", path, params=params)

    def post_json(
        self,
        path: str,
        *,
        json: Any | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any] | list[Any]:
        """POST a JSON body and return the JSON answer, e.g. a search.

        Args:
            path: Endpoint path, e.g. ``/links/search``.
            json: JSON-serializable body.
            params: Query parameters.

        Returns:
            The parsed JSON body, a ``dict`` or a ``list``.

        Raises:
            ProviderApiError: As ``get_json``.
            DataNotFoundError: As ``get_json``.
        """
        return self._call("POST", path, json=json, params=params)

    def has_module(self, module: str) -> bool:
        """Tell whether the token's licence includes a module.

        Sends ``HEAD /v2/<module>/risklist``: a 403 means the module is not licensed.

        Args:
            module: Module name, e.g. ``vulnerability``.

        Returns:
            ``False`` on a 403, ``True`` when the endpoint answers.

        Raises:
            ProviderApiError: As ``get_json``, except that a 403 returns ``False``.
        """
        path = f"/v2/{module}/risklist"
        try:
            response = self._raw_request("HEAD", path)
            if response.status_code == 403:
                return False
            if not response.ok:
                self._raise_for_status(response, "HEAD", path)
        except (ApiClientError, requests.exceptions.RequestException) as err:
            raise self._provider_error(err, path) from err
        return True

    def paginate(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        limit: int = 100,
    ) -> Generator[list[Any], None, None]:
        """Iterate over every page of a ``from`` / ``limit`` paginated endpoint.

        Reads the ``counts`` (``total`` and ``returned``) of each page and stops once
        ``total`` results have been read. The results are the ``data`` list, or
        ``data.results`` when ``data`` is an object.

        Args:
            path: Endpoint path, e.g. ``/v2/alert/search``.
            params: Query parameters, without ``from`` and ``limit`` (they are set here).
            limit: Results per page.

        Yields:
            The results of each page.

        Raises:
            ProviderApiError: As ``get_json``, plus ``ProviderApiInvalidResponseError``
                if a page has an unexpected shape or does not advance.
        """
        offset = 0
        while True:
            body = self.get_json(
                path, params={**(params or {}), "from": offset, "limit": limit}
            )
            results, returned, total = self._read_page(body, path)
            if results:
                yield results
            offset += returned
            if offset >= total:
                return
            if returned <= 0:
                # A page that returns nothing while results remain would loop forever
                raise ProviderApiInvalidResponseError(
                    f"Recorded Future returned an empty page before the end for {path}"
                )

    @staticmethod
    def _read_page(body: Any, path: str) -> tuple[list[Any], int, int]:
        """Return the results, ``returned`` and ``total`` of a page, or refuse it.

        A malformed page must not end an import early as if it had finished.
        """
        counts = body.get("counts") if isinstance(body, dict) else None
        data = body.get("data") if isinstance(body, dict) else None
        results = data.get("results") if isinstance(data, dict) else data
        returned = counts.get("returned") if isinstance(counts, dict) else None
        total = counts.get("total") if isinstance(counts, dict) else None
        if (
            not isinstance(results, list)
            or isinstance(returned, bool)
            or not isinstance(returned, int)
            or isinstance(total, bool)
            or not isinstance(total, int)
        ):
            raise ProviderApiInvalidResponseError(
                f"Recorded Future returned an unexpected page for {path}"
            )
        return results, returned, total
