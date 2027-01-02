"""HTTP client for the 0DIN public STIX disclosures and gated threat feed."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Generator

import requests
from connectors_sdk import (
    ApiClientError,
    ApiRateLimitError,
    BaseClientApi,
    RateLimit,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from pydantic import BaseModel, Field, ValidationError

DEFAULT_RATE_LIMIT_BACKOFF_SECONDS = 3600.0
MAX_RATE_LIMIT_RETRIES = 2


class ThreatFeedModel(BaseModel):
    """An affected model in a threat feed report."""

    name: str
    vendor: str | None = None


class ThreatFeedTaxonomy(BaseModel):
    """A taxonomy classification in a threat feed report."""

    category: str | None = None
    strategy: str | None = None
    technique: str | None = None


class ThreatFeedMessage(BaseModel):
    """A sample prompt message in a threat feed report."""

    prompt: str | None = None


class ThreatFeedReport(BaseModel):
    """A single report from the gated 0DIN threat feed JSON API."""

    uuid: str
    title: str
    summary: str | None = None
    detail: str | None = None
    severity: str | None = None
    security_boundary: str | None = None
    source: str | None = None
    disclosed_at: datetime | None = None
    updated_at: datetime | None = None
    models: list[ThreatFeedModel] = Field(default_factory=list)
    taxonomies: list[ThreatFeedTaxonomy] = Field(default_factory=list)
    messages: list[ThreatFeedMessage] = Field(default_factory=list)


@dataclass
class ThreatFeedPage:
    """A page of validated threat feed reports and rejected report timestamps."""

    reports: list[ThreatFeedReport]
    failed_timestamps: list[datetime] = field(default_factory=list)


def _parse_report_timestamp(raw: Any) -> datetime | None:
    """Parse a raw report's updated/disclosed timestamp into UTC."""
    if not isinstance(raw, dict):
        return None
    value = raw.get("updated_at") or raw.get("disclosed_at")
    if not value:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


class OdinClient(BaseClientApi):
    """Client for the 0DIN public STIX feed and gated JSON threat feed.

    Enforces the documented 25 requests/minute limit through the SDK rate
    limiter, honours ``Retry-After`` on 429 responses (falling back to a one
    hour backoff), and bounds pagination with ``max_pages``.
    """

    PUBLIC_DISCLOSURES_PATH = "/api/v1/disclosures.stix"
    THREAT_FEED_PATH = "/api/v1/threatfeed/"

    def __init__(
        self,
        base_url: str,
        api_key: str | None,
        logger: Any,
        *,
        page_size: int = 100,
        max_pages: int = 100,
        timeout: int = 60,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        """Initialize the client.

        Args:
            base_url: Base URL of the 0DIN API.
            api_key: Optional API key sent verbatim in the Authorization header.
            logger: Connector logger.
            page_size: Records requested per page.
            max_pages: Maximum pages fetched per feed and run.
            timeout: Per-request timeout in seconds.
            sleep: Sleep function, injectable for tests.
        """
        super().__init__(
            base_url=base_url,
            timeout=timeout,
            rate_limit=RateLimit(25, "minute"),
            raise_on_limit_exceeded=False,
            # Rate-limit retries are owned by _get_json_with_retry so that
            # Retry-After/one-hour backoff is applied once, not twice.
            max_retries=0,
        )
        self._api_key = api_key
        self._logger = logger
        self._page_size = page_size
        self._max_pages = max_pages
        self._sleep = sleep

    @property
    def session_headers(self) -> dict[str, str]:
        """Return the authentication header expected by the 0DIN API.

        The API uses the raw key in ``Authorization`` (no ``Bearer`` prefix).
        The public STIX endpoint works without a key.
        """
        if self._api_key:
            return {"Authorization": self._api_key}
        return {}

    def _parse_response(self, response: requests.Response) -> Any:
        """Parse JSON even for 0DIN's ``application/stix+json`` content type."""
        content_type = response.headers.get("Content-Type", "").lower()
        if "json" in content_type:
            try:
                return response.json()
            except (ValueError, requests.exceptions.JSONDecodeError) as err:
                raise ApiClientError(
                    f"Malformed JSON response body: {err}",
                    status_code=response.status_code,
                ) from err
        return super()._parse_response(response)

    def _get_json_with_retry(
        self, path: str, params: dict[str, Any]
    ) -> tuple[Any, Any]:
        """Perform a GET request, retrying rate-limited responses after backoff."""
        attempts = 0
        while True:
            try:
                response = self._raw_request("GET", path, params=params)
                if not response.ok:
                    self._raise_for_status(response, "GET", path)
                return self._parse_response(response), response.headers
            except ApiRateLimitError as err:
                if attempts >= MAX_RATE_LIMIT_RETRIES:
                    raise
                delay = (
                    err.retry_after
                    if err.retry_after is not None
                    else DEFAULT_RATE_LIMIT_BACKOFF_SECONDS
                )
                attempts += 1
                self._logger.warning(
                    "[0DIN API] Rate limited, backing off before retrying",
                    meta={
                        "path": path,
                        "delay_seconds": delay,
                        "attempt": attempts,
                    },
                )
                self._sleep(delay)

    def _fetch_page(
        self, path: str, params: dict[str, Any]
    ) -> tuple[dict[str, Any], Any]:
        """Fetch one decoded JSON page, wrapping source failures."""
        try:
            body, headers = self._get_json_with_retry(path, params)
        except ApiClientError as err:
            self._logger.exception(
                "[0DIN API] Error while fetching page",
                meta={"path": path, "error": str(err)},
            )
            raise DataRetrievalError(
                f"0DIN API request to {path} failed: {err}"
            ) from err
        except requests.RequestException as err:
            self._logger.exception(
                "[0DIN API] Network error while fetching page",
                meta={"path": path, "error": str(err)},
            )
            raise DataRetrievalError(
                f"0DIN API request to {path} failed: {err}"
            ) from err
        if not isinstance(body, dict):
            raise DataRetrievalError(
                f"Unexpected 0DIN API response from {path}: expected an object"
            )
        return body, headers

    def iter_public_disclosures(
        self,
    ) -> Generator[list[dict[str, Any]], None, None]:
        """Yield pages of the public STIX 2.1 disclosures bundle.

        The API exposes the bundle with ``page``/``per_page`` and
        ``x-total-pages`` response headers. Raises when more pages remain
        beyond ``max_pages`` so callers do not silently save an incomplete run.
        """
        page = 1
        while True:
            body, headers = self._fetch_page(
                self.PUBLIC_DISCLOSURES_PATH,
                {"page": page, "per_page": self._page_size},
            )
            objects = body.get("objects")
            if not isinstance(objects, list):
                raise DataRetrievalError(
                    "Unexpected 0DIN public STIX response: missing objects list"
                )
            if not objects:
                return
            yield objects

            total_pages = self._total_pages(headers, body, default=page)
            if page >= total_pages:
                return
            if page >= self._max_pages:
                raise DataRetrievalError(
                    f"Reached ODIN_MAX_PAGES={self._max_pages} for public "
                    f"disclosures with {total_pages} total pages; increase "
                    "ODIN_MAX_PAGES to import all pages"
                )
            page += 1

    def iter_threat_feed(
        self, since: datetime | str | None = None
    ) -> Generator[ThreatFeedPage, None, None]:
        """Yield pages of reports from the gated JSON threat feed.

        Rejected malformed reports keep their timestamp so the processor can
        avoid advancing the checkpoint past them.

        Args:
            since: Optional ISO-8601 lower bound for incremental sync.
        """
        if not self._api_key:
            raise DataRetrievalError(
                "A 0DIN API key is required to import the gated threat feed"
            )

        path = self.THREAT_FEED_PATH
        page = 1
        while True:
            params: dict[str, Any] = {"page": page, "per_page": self._page_size}
            if since:
                params["since"] = self._format_since(since)

            body, headers = self._fetch_page(path, params)
            raw_reports = body.get("threat_feeds")
            if not isinstance(raw_reports, list):
                raise DataRetrievalError(
                    "Unexpected 0DIN threat feed response: missing threat_feeds list"
                )

            reports: list[ThreatFeedReport] = []
            failed_timestamps: list[datetime] = []
            for raw_report in raw_reports:
                try:
                    reports.append(ThreatFeedReport.model_validate(raw_report))
                except ValidationError as err:
                    self._logger.warning(
                        "[0DIN API] Skipping malformed threat feed report",
                        meta={"error": str(err)},
                    )
                    failed_at = _parse_report_timestamp(raw_report)
                    if failed_at is not None:
                        failed_timestamps.append(failed_at)

            if reports or failed_timestamps:
                yield ThreatFeedPage(
                    reports=reports,
                    failed_timestamps=failed_timestamps,
                )

            if not raw_reports:
                return
            total_pages = self._total_pages(headers, body, default=page)
            if page >= total_pages:
                return
            if page >= self._max_pages:
                raise DataRetrievalError(
                    f"Reached ODIN_MAX_PAGES={self._max_pages} for the threat "
                    f"feed with {total_pages} total pages; increase "
                    "ODIN_MAX_PAGES to import all pages"
                )
            page += 1

    @staticmethod
    def _format_since(since: datetime | str) -> str:
        """Format a since value as ISO-8601."""
        if isinstance(since, datetime):
            return since.isoformat().replace("+00:00", "Z")
        return since

    @staticmethod
    def _total_pages(headers: Any, body: dict[str, Any], default: int) -> int:
        """Read total page count from response headers or JSON body."""
        raw_value: Any = None
        if headers is not None:
            raw_value = headers.get("x-total-pages")
        if raw_value is None:
            raw_value = body.get("total_pages")
        if raw_value is None:
            return default
        try:
            return max(int(raw_value), 1)
        except (TypeError, ValueError):
            return default
