"""HTTP client of the BreachSpider API.

One call: the device check, `POST /api/v1/assets/correlate-cves`. It takes a device's vendor, product and
version as an inventory writes them and returns the CVEs that affect that exact version
(https://breachspider.com/docs/api/correlate/).

`BaseClientApi` (from `connectors-sdk`) provides the session, the retries on 429 and 5xx, and the typed HTTP
errors. Errors go up to the processor.
"""

from typing import Any

from breachspider_client.models import DeviceResult
from connectors_sdk import BaseClientApi

ASSET_ID = "opencti-software"  # a neutral identifier: no host name, address or serial number is ever sent


class BreachSpiderClient(BaseClientApi):
    """Client of the BreachSpider REST API."""

    def __init__(self, base_url: str, api_key: str):
        super().__init__(base_url=base_url)
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """Bearer authentication. Never log these headers: they hold the API key."""
        return {
            "Accept": "application/json",
            "Authorization": "Bearer " + self._api_key,
        }

    def check_device(
        self,
        vendor: str | None,
        product: str,
        version: str,
        *,
        page: int = 1,
        page_size: int = 250,
        confirmed_only: bool = False,
    ) -> DeviceResult:
        """Check one device and return its result (one page of its CVEs).

        Args:
            vendor: The vendor, as the inventory writes it (may be empty).
            product: The product or model.
            version: The firmware or software version.
            page: The CVE page to return (1-based).
            page_size: CVEs per page (1 to 1000).
            confirmed_only: Return only the CVEs confirmed for this version.

        Returns:
            The device result, validated against `DeviceResult`.

        Raises:
            ApiClientError: If the request fails.
        """
        asset: dict[str, Any] = {
            "asset_id": ASSET_ID,
            "product": product,
            "version": version,
        }
        if vendor:
            asset["vendor"] = vendor
        body = {
            "assets": [asset],
            "options": {
                "cve_page": page,
                "cve_page_size": page_size,
                "confirmed_only": confirmed_only,
                "include_capec": False,
            },
        }
        response = self._post("/api/v1/assets/correlate-cves", json=body)
        return DeviceResult.model_validate(response["data"]["results"][0])
