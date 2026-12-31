"""Client of the NVD API 2.0 (CVE and CPE).

Documentation: https://nvd.nist.gov/developers
"""

from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any, TypeVar
from urllib.parse import quote

import requests
from connectors_sdk import BaseClientApi
from nvd_client.cpe import Cpe, Product
from nvd_client.models import CpeRecord, Cve
from pydantic import BaseModel, ValidationError

# NVD allows 5 requests per 30 seconds without key, 50 with a key. Requests are
# spaced out, because the NVD window is rolling.
RATE_LIMIT = "1/6 second"
RATE_LIMIT_WITH_KEY = "1/1 second"
MAX_PERIOD = timedelta(days=120)  # above it, NVD refuses the request

ModelT = TypeVar("ModelT", bound=BaseModel)


class NvdClient(BaseClientApi):
    """Read the CVE and the CPE of NVD."""

    def __init__(self, base_url: str, api_key: str | None = None) -> None:
        """Create the client. The API key is optional, but 10 times faster."""
        super().__init__(
            base_url=base_url,
            timeout=120,
            backoff_factor=3,
            rate_limit=RATE_LIMIT_WITH_KEY if api_key else RATE_LIMIT,
            raise_on_limit_exceeded=False,  # wait instead
        )
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """The HTTP headers sent with every request."""
        return {"apiKey": self._api_key} if self._api_key else {}

    def _raw_request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        """Log the error message of NVD, which is only in a response header.

        Example: an invalid API key is a 404 with the message `Invalid apiKey.`
        """
        response = super()._raw_request(method, path, **kwargs)
        if not response.ok:
            self.logger.warning(
                "NVD refused the request",
                meta={
                    "status_code": response.status_code,
                    "nvd_message": response.headers.get("message"),
                },
            )
        return response

    def _paginate(
        self, path: str, params: dict[str, str | None], key: str
    ) -> Iterator[dict[str, Any]]:
        """Iterate over the items of all the pages.

        Args:
            path: The API path.
            params: The query parameters. `None` means a flag without value.
            key: The key of the items in the response.
        """
        # Built by hand: `requests` cannot send a flag without value
        query = "&".join(
            name if value is None else f"{name}={quote(value, safe=':*')}"
            for name, value in params.items()
        )
        start_index = 0
        while True:
            page = self._get(f"{path}?{query}&startIndex={start_index}")
            items = page.get(key, [])
            yield from items
            start_index += len(items)
            if not items or start_index >= page["totalResults"]:
                return

    def _validate(
        self, model: type[ModelT], items: Iterator[Any], key: str
    ) -> list[ModelT]:
        """Validate the items. An invalid one is skipped, not to lose the others."""
        valid_items = []
        for item in items:
            try:
                valid_items.append(model.model_validate(item[key]))
            except ValidationError as err:
                self.logger.warning(
                    "Skipping an unexpected NVD record",
                    meta={
                        "id": item[key].get("id") or item[key].get("cpeName"),
                        "error": str(err),
                    },
                )
        return valid_items

    def _get_cves(
        self, params: dict[str, str | None], modified_since: datetime | None
    ) -> list[Cve]:
        params = {**params, "noRejected": None}
        if modified_since:
            # NVD requires both dates
            now = datetime.now(timezone.utc)
            start = max(modified_since, now - MAX_PERIOD)
            params["lastModStartDate"] = start.isoformat(timespec="milliseconds")
            params["lastModEndDate"] = now.isoformat(timespec="milliseconds")
        items = self._paginate("cves/2.0", params, "vulnerabilities")
        return self._validate(Cve, items, "cve")

    def _get_cpes(self, params: dict[str, str | None]) -> list[CpeRecord]:
        items = self._paginate("cpes/2.0", params, "products")
        return self._validate(CpeRecord, items, "cpe")

    def get_cves_by_version(
        self, cpe: Cpe, modified_since: datetime | None = None
    ) -> list[Cve]:
        """Get the CVEs that affect a precise version.

        `modified_since` (with a time zone) keeps the CVEs published or modified since
        this date. The publication date is not enough: NVD often adds the affected
        products to a CVE days or months after its publication.

        NVD compares the version with the affected ranges, so this also works with
        a version that is not in the CPE dictionary. `isVulnerable` is not enough to
        exclude the CVEs where the product is only the platform of the vulnerable one:
        the caller has to filter them.
        """
        return self._get_cves(
            {"cpeName": cpe.name, "isVulnerable": None}, modified_since
        )

    def get_cves_by_product(
        self, product: Product, modified_since: datetime | None = None
    ) -> list[Cve]:
        """Get the CVEs that mention a product, whatever the version.

        In some of them, the product is only the platform of the vulnerable one:
        the caller has to filter them. See `get_cves_by_version` for `modified_since`.
        """
        return self._get_cves(
            {"virtualMatchString": product.match_string}, modified_since
        )

    def get_cpes(self, match_string: str) -> list[CpeRecord]:
        """Get the CPE dictionary entries that match a CPE (or its beginning)."""
        return self._get_cpes({"cpeMatchString": match_string})

    def search_cpes(self, keywords: str) -> list[CpeRecord]:
        """Get the CPE dictionary entries whose title has all the keywords."""
        return self._get_cpes({"keywordSearch": keywords})
