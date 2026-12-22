"""HTTP client of the IPWho.org IP geolocation API.

Documentation: https://www.ipwho.org/docs
"""

import copy

from connectors_sdk import ApiClientError, BaseClientApi
from ipwho_client.models import IPWhoResponse
from pydantic import ValidationError


def _status_only(error: ApiClientError, method: str, path: str) -> ApiClientError:
    """A copy of an API error that holds the HTTP status only.

    The SDK errors keep the response body (`response_body`) and, for a malformed
    body, an excerpt of it in the message and the exception chain. The copy has
    the same class (so `ApiNotFoundError`, `ApiRateLimitError`... still work), no
    body and no chain.
    """
    clean = copy.copy(error)
    clean.args = (f"HTTP {error.status_code} on {method} {path}",)
    clean.response_body = None
    clean.__cause__ = None
    clean.__context__ = None
    return clean


class IPWhoClient(BaseClientApi):
    """Client of the IPWho.org API (`GET /ip/{ip}`)."""

    def __init__(self, base_url: str, api_key: str):
        """Create the client.

        Args:
            base_url: The IPWho.org API base URL.
            api_key: The IPWho.org API key.
        """
        # No automatic retry: the SDK would wait for the whole `Retry-After` of a
        # 429, which can stall the enrichment queue for hours when a quota is
        # used up. A failed enrichment is reported and can be run again.
        super().__init__(base_url=base_url, timeout=30, max_retries=0)
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request. The API key is sent here, never in the URL."""
        return {
            "Accept": "application/json",
            "X-API-Key": self._api_key,
        }

    def get_ip(self, ip: str) -> IPWhoResponse:
        """Look up a public IPv4 or IPv6 address.

        Redirects are not followed, so the key is never sent to another host,
        and a redirect is an error.

        Args:
            ip: A single IP address.

        Returns:
            The response, validated against `IPWhoResponse`.

        Raises:
            ApiClientError: If the request fails (invalid key, quota exceeded,
                unknown address, redirect, unreadable body...). The message
                holds the HTTP status only, and the error holds neither the
                response body nor the exception it comes from.
        """
        path = f"/ip/{ip}"
        failure: ApiClientError | None = None
        parsed: object = None
        try:
            response = self._raw_request("GET", path, allow_redirects=False)
            if 300 <= response.status_code < 400:
                raise ApiClientError(
                    f"Redirect ({response.status_code}) on GET {path} not followed",
                    status_code=response.status_code,
                )
            if not response.ok:
                self._raise_for_status(response, "GET", path)
            parsed = self._parse_response(response)
        except ApiClientError as err:
            failure = _status_only(err, "GET", path)
        if failure is not None:
            raise failure
        try:
            return IPWhoResponse.model_validate(parsed)
        except ValidationError:
            pass
        # Raised outside the `except`, so the error has no chain: pydantic keeps
        # the rejected input in `ValidationError.errors()`.
        raise ApiClientError(
            "Unexpected response format on GET " + path,
            status_code=response.status_code,
        )
