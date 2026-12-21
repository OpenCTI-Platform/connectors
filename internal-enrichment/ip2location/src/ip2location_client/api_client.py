"""HTTP client of the IP2Location.io IP geolocation API.

Documentation: https://www.ip2location.io/ip2location-documentation
"""

from connectors_sdk import BaseClientApi
from ip2location_client.models import IPGeolocation


class IP2LocationClient(BaseClientApi):
    """Client of the IP2Location.io API (`GET /?ip=<address>`)."""

    def __init__(self, base_url: str, api_key: str):
        """Create the client.

        Args:
            base_url: The IP2Location.io API base URL.
            api_key: The IP2Location.io API key.
        """
        super().__init__(base_url=base_url)
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request. The API key is sent here, never in the URL."""
        return {
            "Accept": "application/json",
            "Authorization": "Bearer " + self._api_key,
        }

    def get_ip_geolocation(self, ip: str) -> IPGeolocation:
        """Look up an IPv4 or IPv6 address.

        Args:
            ip: A single IP address.

        Returns:
            The response, validated against `IPGeolocation`.

        Raises:
            ApiClientError: If the request fails (invalid key, quota exceeded...).
        """
        return IPGeolocation.model_validate(self._get("/", params={"ip": ip}))
