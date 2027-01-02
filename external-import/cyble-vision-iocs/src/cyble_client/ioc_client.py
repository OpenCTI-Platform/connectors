"""HTTP client for the Cyble Vision IOC API (v4)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Generator

from connectors_sdk import ApiClientError, BaseClientApi
from connectors_sdk.client.exceptions import ApiRateLimitError, ApiServerError
from cyble_client.errors import InvalidResponseError

IOCS_PATH = "/engine/api/v4/y/iocs"
PAGE_SIZE = 100
MAX_PAGES = 10000
# The SDK session retries only idempotent methods, so POST queries are
# retried here: on 429, 5xx and network errors.
MAX_ATTEMPTS = 5
BACKOFF_SECONDS = 2.0
BACKOFF_MAX_SECONDS = 60.0


def to_api_datetime(value: datetime) -> str:
    """Format a datetime the way the IOC API expects: seconds + Z."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class IocFilters:
    """Customer filters sent with every IOC query."""

    ioc_types: list[str]
    min_risk_score: int
    max_risk_score: int
    confidence_ratings: list[str] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)
    industries: list[str] = field(default_factory=list)
    country_codes: list[str] = field(default_factory=list)
    threat_actors: list[str] = field(default_factory=list)
    malware: list[str] = field(default_factory=list)
    behaviour_tags: list[str] = field(default_factory=list)

    def to_body(self) -> dict[str, Any]:
        """Request fields for these filters. Empty optional filters are left out."""
        body: dict[str, Any] = {
            "iocType": ",".join(self.ioc_types),
            "riskRating": {
                "gte": str(self.min_risk_score),
                "lte": str(self.max_risk_score),
            },
        }
        optional = {
            "confidentRating": self.confidence_ratings,
            "regions": self.regions,
            "industries": self.industries,
            "countryCodes": self.country_codes,
            "threat_actors": self.threat_actors,
            "threat_malwares": self.malware,
            "behaviour_tags": self.behaviour_tags,
        }
        for key, values in optional.items():
            if values:
                body[key] = ", ".join(values)
        return body


class CybleIocClient(BaseClientApi):
    """Paged POST queries against the IOC API, one request per second."""

    def __init__(
        self,
        *,
        base_url: str,
        api_token: str,
        logger,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        super().__init__(
            base_url=base_url.rstrip("/"),
            max_retries=8,
            rate_limit="1/second",
            raise_on_limit_exceeded=False,
        )
        self._api_token = api_token
        self._logger = logger
        self._sleep = sleep

    @property
    def session_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._api_token}",
        }

    def iter_iocs(
        self, *, filters: IocFilters, since: datetime, until: datetime
    ) -> Generator[list[dict[str, Any]], None, None]:
        """Yield pages of IOCs whose last_seen falls in [since, until]."""
        base = {
            "startDate": to_api_datetime(since),
            "endDate": to_api_datetime(until),
            "dateFilterBy": "last_seen",
            "order": "desc",
            **filters.to_body(),
            "countOnly": False,
            "limit": PAGE_SIZE,
        }
        for page in range(1, MAX_PAGES + 1):
            response = self._post_with_retry({**base, "page": page})
            iocs, has_next = self._parse(response)
            self._logger.info(
                "Fetched Cyble Vision IOC page",
                meta={
                    "since": base["startDate"],
                    "until": base["endDate"],
                    "page": page,
                    "count": len(iocs),
                },
            )
            if iocs:
                yield iocs
            if not has_next or not iocs:
                return
        # Raise so the slice is retried next run instead of being marked done.
        raise ApiClientError(f"IOC pagination exceeded {MAX_PAGES} pages")

    def _post_with_retry(self, body: dict[str, Any]) -> Any:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                return self._post(IOCS_PATH, json=body)
            # requests' network errors (connection, timeout) are OSErrors.
            except (ApiRateLimitError, ApiServerError, OSError) as err:
                if attempt == MAX_ATTEMPTS:
                    if isinstance(err, ApiClientError):
                        raise
                    raise ApiClientError(
                        f"Network error on POST {IOCS_PATH}: {err}"
                    ) from err
                wait = min(BACKOFF_SECONDS * 2 ** (attempt - 1), BACKOFF_MAX_SECONDS)
                if isinstance(err, ApiRateLimitError) and err.retry_after:
                    wait = min(max(wait, err.retry_after), BACKOFF_MAX_SECONDS)
                self._logger.warning(
                    "Cyble Vision IOC request failed, retrying",
                    meta={
                        "page": body.get("page"),
                        "attempt": attempt,
                        "wait_seconds": wait,
                        "error": str(err),
                    },
                )
                self._sleep(wait)
        raise AssertionError("unreachable")

    @staticmethod
    def _parse(response: Any) -> tuple[list[dict[str, Any]], bool]:
        # An error must raise rather than read as an empty page: the slice
        # checkpoint only moves after a clean fetch.
        if not isinstance(response, dict):
            raise InvalidResponseError("Unexpected Cyble Vision IOC response")
        if response.get("success") is False:
            raise InvalidResponseError("Cyble Vision IOC API returned success=false")
        data = response.get("data")
        if not isinstance(data, dict):
            raise InvalidResponseError("Cyble Vision IOC response has no data object")
        # An empty window comes back as an explicit []; a missing or null list
        # is a broken response, not an empty page.
        iocs = data.get("iocs")
        if not isinstance(iocs, list):
            raise InvalidResponseError("Cyble Vision IOC data.iocs is not a list")
        pagination = data.get("pagination") or {}
        return [i for i in iocs if isinstance(i, dict)], bool(pagination.get("next"))
