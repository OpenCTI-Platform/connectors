"""Clients of the two feeds."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from connectors_sdk import ApiClientError, BaseClientApi, RateLimit
from tajapps_client.models import FreeFeed, RealTimePage

USER_AGENT = "OpenCTI-connector-tajapps-android-c2/1.0"
PAGE_SIZE = 500


class InvalidCursorError(ApiClientError):
    """The API does not know this cursor any more: start again from a date."""


class FreeFeedClient(BaseClientApi):
    """The free feed: one JSON file with every indicator, 7 days after the paid feed."""

    @property
    def session_headers(self) -> dict[str, str]:
        """Tell the feed which tool is asking."""
        return {"User-Agent": USER_AGENT}

    def get_feed(self) -> FreeFeed:
        """Download the feed."""
        return FreeFeed.model_validate(self._get(self._base_url))


class RealTimeClient(BaseClientApi):
    """The real-time API of a subscription."""

    def __init__(self, base_url: str, api_key: str) -> None:
        """Create the client, within the API's limit of requests."""
        super().__init__(
            base_url,
            rate_limit=RateLimit(50, "minute"),
            raise_on_limit_exceeded=False,
        )
        self._api_key = api_key

    @property
    def session_headers(self) -> dict[str, str]:
        """Authenticate every request."""
        return {
            "User-Agent": USER_AGENT,
            "Authorization": f"Bearer {self._api_key}",
        }

    def get_page(
        self,
        collection: Literal["live", "historical"],
        *,
        since: datetime | None = None,
        cursor: str | None = None,
        indicator_classes: list[str],
        countries: list[str] | None = None,
    ) -> RealTimePage:
        """Get the indicators of a collection that changed after a cursor or since a date."""
        params: dict[str, Any] = {
            "collection": collection,
            "class": ",".join(indicator_classes),
            "limit": PAGE_SIZE,
        }
        if countries:
            params["country"] = ",".join(countries)
        if cursor:
            params["cursor"] = cursor
        elif since:
            params["since"] = since.astimezone(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        try:
            return RealTimePage.model_validate(self._get("indicators", params=params))
        except ApiClientError as err:
            if cursor and err.status_code == 400:
                raise InvalidCursorError(str(err), status_code=400) from err
            raise
