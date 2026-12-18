"""HTTP client for the HC IntelLab Data API.

A Data API is created in HC IntelLab (Data API page) and has its own URL,
`https://<host>/v1/data-api/<api-id>`, and an auth code sent in the
`X-Export-Key` header. With its format set to STIX 2.1 it returns one page of the
team's shared entities as a STIX bundle, plus two HC IntelLab fields:

    x_hc_pagination: {total, limit, offset, nextOffset}
    x_hc_sync:       {syncedAt, updatedSince, deleted?: [{id, deletedAt, stixId}]}

Pass the `syncedAt` of the first page of one sync as `updatedSince` of the next
to only get what changed. The first page of such a sync also lists the entities
deleted since then.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from connectors_sdk import BaseClientApi
from hc_intellab_client.models import DataApiPage

EXPORT_KEY_HEADER = "X-Export-Key"


class DataApiFormatError(Exception):
    """Raised when the Data API isn't set to return STIX 2.1."""


class HcIntellabClient(BaseClientApi):
    """Reads pages of a team's entities from one HC IntelLab Data API.

    Retries with backoff on 408/429/5xx come from `BaseClientApi`.
    """

    def __init__(self, api_url: str, export_key: str, *, timeout: int = 60) -> None:
        """Split the Data API URL into its base and its id.

        Args:
            api_url: The URL shown on the Data API page in HC IntelLab,
                e.g. `https://kong.hellocyberlab.io/v1/data-api/<api-id>`.
            export_key: The Data API's auth code.
            timeout: Request timeout in seconds.
        """
        base_url, _, api_id = api_url.strip().rstrip("/").rpartition("/")
        if not base_url or not api_id:
            raise ValueError(
                "HC_INTELLAB_API_URL must be the full Data API URL, "
                "e.g. https://kong.hellocyberlab.io/v1/data-api/<api-id>"
            )

        super().__init__(base_url, timeout=timeout)
        self._api_id = api_id
        self._export_key = export_key

    @property
    def session_headers(self) -> dict[str, str]:
        """Authenticate every request with the Data API's auth code."""
        return {EXPORT_KEY_HEADER: self._export_key}

    def read_page(
        self,
        *,
        limit: int,
        offset: int = 0,
        updated_since: datetime | None = None,
    ) -> DataApiPage:
        """Read one page of entities as a STIX bundle.

        Args:
            limit: Entities per page (the Data API allows 1 to 500).
            offset: How many entities to skip.
            updated_since: Only entities changed since then. On the first page
                this also returns the entities deleted since then.

        Returns:
            The validated page.

        Raises:
            DataApiFormatError: If the Data API returns its JSON format.
        """
        params: dict[str, Any] = {"limit": limit, "offset": offset}
        if updated_since is not None:
            params["updatedSince"] = updated_since.isoformat()

        body = self._get(self._api_id, params=params)

        if not isinstance(body, dict) or body.get("type") != "bundle":
            raise DataApiFormatError(
                "This Data API doesn't return STIX. In HC IntelLab, open the Data API "
                "and set its format to STIX 2.1."
            )

        return DataApiPage.model_validate(body)
