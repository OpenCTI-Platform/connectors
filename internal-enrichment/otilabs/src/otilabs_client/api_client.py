"""HTTP client for the OTI Labs Domain Intelligence API."""

from urllib.parse import quote

from connectors_sdk import ApiClientError, BaseClientApi
from otilabs_client.models import DomainAnswer

VERSION = "1.0.0"


class OTILabsClient(BaseClientApi):
    """Client for `GET /lookup/{domain}`.

    The API key is sent in the `X-OTI-Key` header, never in the URL.
    """

    def __init__(self, base_url: str, api_key: str) -> None:
        """Create the client.

        Args:
            base_url: The OTI Labs API base URL.
            api_key: The OTI Labs API key.
        """
        super().__init__(base_url=base_url, timeout=60)
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """The headers of every request. Never log them: they hold the API key."""
        return {
            "Accept": "application/json",
            "User-Agent": f"otilabs-opencti/{VERSION}",
            "X-OTI-Key": self._api_key,
        }

    def lookup(self, domain: str) -> DomainAnswer | None:
        """Look up a domain name or a hostname.

        Args:
            domain: The name to look up.

        Returns:
            The answer, or `None` when the API refuses the name (HTTP 400).

        Raises:
            ApiClientError: On any other HTTP error (401 for an invalid key, 402
                when the key has no lookups left, 429 after the retries, 5xx...).
            pydantic.ValidationError: When the answer is not the expected JSON.
        """
        try:
            response = self._get("/lookup/" + quote(domain, safe=""))
        except ApiClientError as err:
            if err.status_code == 400:
                return None
            raise
        return DomainAnswer.model_validate(response)
