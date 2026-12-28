"""HTTP client for the InternetData API."""

from connectors_sdk import ApiClientError, BaseClientApi
from internetdata_client.models import IPAnswer

VERSION = "1.0.0"


class InternetDataClient(BaseClientApi):
    """Client for `GET /{ip}` of the InternetData API.

    The API key is optional: without one the API answers the privacy relay and
    Tor flags, the country and the ASN; a paid key adds the VPN and proxy flags,
    the city, the company and the abuse contact. It is sent in the `Authorization`
    header, never in the URL.
    """

    def __init__(self, base_url: str, api_key: str | None = None) -> None:
        """Create the client.

        Args:
            base_url: The InternetData API base URL.
            api_key: The InternetData API key, or `None` for keyless lookups.
        """
        super().__init__(base_url=base_url, timeout=30)
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """The headers of every request. Never log them: they hold the API key."""
        headers = {
            "Accept": "application/json",
            "User-Agent": f"internetdata-opencti/{VERSION}",
        }
        if self._api_key:
            headers["Authorization"] = "Bearer " + self._api_key
        return headers

    def lookup(self, ip: str) -> IPAnswer | None:
        """Look up a single public IPv4 or IPv6 address.

        Args:
            ip: The IP address, as `ipaddress` writes it.

        Returns:
            The answer, or `None` when the API refuses the address (HTTP 400).

        Raises:
            ApiClientError: On any other HTTP error (401 for an invalid key, 429
                after the retries, 5xx...).
            pydantic.ValidationError: When the answer is not a JSON object.
        """
        try:
            response = self._get("/" + ip)
        except ApiClientError as err:
            if err.status_code == 400:
                return None
            raise
        return IPAnswer.model_validate(response)
