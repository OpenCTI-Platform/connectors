"""HTTP client for the Rogue22 API (https://rogue22.com/docs).

`BaseClientApi` (from `connectors-sdk`) provides the HTTP session, retries
with backoff on 429 and 5xx, and typed exceptions. This client only adds the
base URL, the API key and the one endpoint the connector needs. It lets API
errors go up to the processor.
"""

from connectors_sdk import BaseClientApi
from rogue22_client.models import IPProfile


class Rogue22Client(BaseClientApi):
    """Client for `GET /v1/ip/{ip}`."""

    def __init__(self, base_url: str, api_key: str):
        """Create the client.

        Args:
            base_url: The API base URL, for example `https://api.rogue22.net/v1`.
            api_key: The Rogue22 API key, sent in the `X-API-Key` header.
        """
        super().__init__(base_url=base_url)
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request. Never log them: they hold the key."""
        return {"Accept": "application/json", "X-API-Key": self._api_key}

    def get_ip_profile(self, ip: str) -> IPProfile:
        """Get everything Rogue22 knows about an address.

        Args:
            ip: An IPv4 or IPv6 address.

        Returns:
            The profile, validated against `IPProfile`. `threat` is False when
            Rogue22 has not seen the address attacking SSH.

        Raises:
            ApiForbiddenError: If the key is not valid for the request (HTTP 403).
            ApiRateLimitError: If the daily limit of the key is reached (HTTP 429).
            ApiClientError: If the request fails for another reason.
        """
        return IPProfile.model_validate(self._get(f"/ip/{ip}"))
