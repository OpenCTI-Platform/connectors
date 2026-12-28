"""HTTP client of the public SiberKapan API."""

from connectors_sdk import BaseClientApi
from siberkapan_client.models import DomainLookup, IPRecord


class SiberkapanClient(BaseClientApi):
    """Client of the public SiberKapan API. The API needs no API key."""

    @property
    def session_headers(self) -> dict[str, str]:
        """The HTTP headers sent with every request."""
        return {
            "Accept": "application/json",
            "User-Agent": "opencti-connector-siberkapan",
        }

    def get_ip(self, ip: str) -> IPRecord:
        """Get the SiberKapan record of an IP address.

        Args:
            ip: The IP address.

        Returns:
            The record of the IP, validated against `IPRecord`.

        Raises:
            ApiNotFoundError: If the IP is not listed in SiberKapan (HTTP 404).
            ApiClientError: If the request fails for another reason.
        """
        return IPRecord.model_validate(self._get(f"/api/v1/ip/{ip}"))

    def lookup_domain(self, value: str) -> DomainLookup:
        """Look up a domain name or a hostname in SiberKapan.

        Never pass a full URL: extract its hostname first, so that credentials,
        paths and query strings are not sent to SiberKapan.

        Args:
            value: The domain name or hostname.

        Returns:
            The lookup result, validated against `DomainLookup`.

        Raises:
            ApiClientError: If the request fails.
        """
        return DomainLookup.model_validate(
            self._get("/api/v1/domain", params={"q": value})
        )
