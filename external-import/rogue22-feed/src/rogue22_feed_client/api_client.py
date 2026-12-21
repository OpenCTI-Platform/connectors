"""HTTP client for the Rogue22 STIX feed (https://rogue22.com/docs).

`BaseClientApi` (from `connectors-sdk`) provides the session, retries with
backoff on 429 and 5xx, and typed errors. This client adds the base URL, the
API key, and one thing the base class does not know: the feed's media type is
`application/stix+json`, which must be parsed as JSON.
"""

import json
from typing import Any

import requests
from connectors_sdk import ApiClientError, BaseClientApi
from rogue22_feed_client.models import FeedIndicator


class Rogue22FeedClient(BaseClientApi):
    """Client for `GET /v1/feed/daily.stix.json`."""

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
        return {"Accept": "application/stix+json", "X-API-Key": self._api_key}

    def _parse_response(self, response: requests.Response) -> Any:
        """Parse `application/stix+json` as JSON; defer to the base class otherwise."""
        if "stix+json" in response.headers.get("Content-Type", "").lower():
            try:
                return json.loads(response.text)
            except ValueError as err:
                raise ApiClientError(
                    f"Malformed STIX response body: {err}",
                    status_code=response.status_code,
                ) from err
        return super()._parse_response(response)

    def get_indicators(
        self, days: int, min_attempts: int, min_sensors: int, ttl_hours: int
    ) -> list[FeedIndicator]:
        """Fetch the current list of SSH attackers.

        Args:
            days: How many days back the list looks.
            min_attempts: Minimum login attempts for an address to be listed.
            min_sensors: Minimum independent sensors that must have seen it.
            ttl_hours: How long, in hours, each indicator is valid.

        Returns:
            The indicators of the bundle, most attempts first. Objects that are
            not an address indicator (identity, marking...) are left out.

        Raises:
            ApiForbiddenError: If the key does not have realtime data (HTTP 403).
            ApiRateLimitError: If the daily limit of the key is reached (HTTP 429).
            ApiClientError: If the request fails for another reason.
        """
        bundle = self._get(
            "/feed/daily.stix.json",
            params={
                "days": days,
                "min": min_attempts,
                "sensors": min_sensors,
                "ttl": ttl_hours,
            },
        )
        objects = bundle.get("objects", []) if isinstance(bundle, dict) else []
        found = (FeedIndicator.from_stix(obj) for obj in objects)
        return [indicator for indicator in found if indicator is not None]
