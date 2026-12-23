import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from typing import Any

import requests
from connector.exceptions import (
    WhisperAuthError,
    WhisperClientError,
    WhisperEntitlementError,
    WhisperQueryError,
    WhisperQuotaError,
    WhisperTransportError,
)
from requests.adapters import HTTPAdapter
from urllib3.exceptions import MaxRetryError, ResponseError
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_BACKOFF = 0.5
# Longest ``Retry-After`` the client sits out. A longer one means a spent
# hourly or daily quota, and waiting for that would block the queue.
MAX_RETRY_AFTER = 60.0
CYPHER_PATH = "/api/query"
QUOTA_QUERY = "CALL whisper.quota()"
CLIENT_NAME = "whisper-opencti"


def _installed_version(package: str) -> str | None:
    """Version of an installed package, or None when it is not installed."""
    try:
        return version(package)
    except PackageNotFoundError:
        return None


# The OpenCTI connectors image sets no CONNECTOR_VERSION, but each of its
# releases pins pycti to the OpenCTI release it ships with.
_PYCTI_VERSION = _installed_version("pycti")


def _client_version() -> str:
    """Connector version sent in the request headers.

    The whisper-opencti Dockerfile sets ``CONNECTOR_VERSION`` from its
    ``VERSION`` build arg (default ``dev``). An image or a source run that sets
    none reports the installed pycti version instead, and ``dev`` without one.
    """
    return os.environ.get("CONNECTOR_VERSION") or _PYCTI_VERSION or "dev"


@dataclass(frozen=True)
class CypherResult:
    """One execution of a Cypher query against the Whisper graph.

    `columns` is the ordered list of RETURN aliases (e.g. ["rel", "name"]).
    """

    columns: list[str]
    rows: list[dict[str, Any]]
    statistics: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Quota:
    """What the API key may still spend, as ``whisper.quota()`` reports it.

    A ``None`` count means the plan has no such limit. ``contact_data`` is
    ``None`` when the API did not say.
    """

    plan: str | None = None
    hourly_remaining: int | None = None
    hourly_reset_at: str | None = None
    daily_remaining: int | None = None
    daily_reset_at: str | None = None
    contact_data: bool | None = None

    @property
    def remaining(self) -> int | None:
        """Requests left before the nearest limit, ``None`` when unlimited."""
        counts = [
            n for n in (self.hourly_remaining, self.daily_remaining) if n is not None
        ]
        return min(counts) if counts else None

    def spent_message(self) -> str:
        """Name the limit that is spent and when it resets."""
        if self.daily_remaining is not None and self.daily_remaining <= 0:
            limit, reset = "daily", self.daily_reset_at
        else:
            limit, reset = "hourly", self.hourly_reset_at
        return _spent_message(limit, reset)


def _spent_message(limit: str, reset: str | None) -> str:
    message = f"the {limit} request quota of the Whisper API key is spent"
    return f"{message}; it resets at {reset}" if reset else message


def _parse_quota(rows: list[dict[str, Any]]) -> Quota:
    values = {row.get("key"): row.get("value") for row in rows if isinstance(row, dict)}

    def count(key: str) -> int | None:
        value = values.get(key)
        # Unlimited plans report the word "unlimited" instead of a number.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        return int(value)

    contact = values.get("contactData")
    return Quota(
        plan=values.get("plan"),
        hourly_remaining=count("hourlyRemaining"),
        hourly_reset_at=values.get("hourlyResetAt"),
        daily_remaining=count("dailyRemaining"),
        daily_reset_at=values.get("dailyResetAt"),
        contact_data=contact if isinstance(contact, bool) else None,
    )


def _retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    """``Retry-After`` in seconds, or ``None`` when absent or unreadable."""
    raw = headers.get("Retry-After")
    if not raw:
        return None
    try:
        return Retry().parse_retry_after(raw)
    except Exception:  # noqa: BLE001 - urllib3 raises its own InvalidHeader
        logger.warning("ignoring unreadable Retry-After header: %r", raw)
        return None


class _RateLimitLoggingRetry(Retry):
    """``urllib3.Retry`` subclass that logs each 429 and caps every wait.

    A ``Retry-After`` above ``MAX_RETRY_AFTER`` ends the retries at once,
    whatever the status: ``increment`` raises, and urllib3 hands the response
    back to the client.

    urllib3 logs retries at WARN by default, which is too coarse for an
    enrichment connector — when Whisper rate-limits, ops want to see it
    at info so they can correlate spikes with quota windows without
    cranking urllib3's whole logger up. Only 429s log here; 5xx retries
    stay on urllib3's default channel.
    """

    def increment(  # type: ignore[override]
        self,
        method=None,
        url=None,
        response=None,
        error=None,
        _pool=None,
        _stacktrace=None,
    ) -> "_RateLimitLoggingRetry":
        retry_after = _retry_after_seconds(getattr(response, "headers", None) or {})
        if retry_after is not None and retry_after > MAX_RETRY_AFTER:
            raise MaxRetryError(
                _pool, url or "", ResponseError(f"Retry-After {retry_after:g}s")
            )
        if getattr(response, "status", None) == 429:
            # ``self.total`` is the retry budget on the current instance and is
            # decremented by ``super().increment()``; clamp so the log never
            # shows a negative count near exhaustion.
            remaining = max(0, self.total - 1) if isinstance(self.total, int) else "?"
            logger.info(
                "Whisper API rate-limited (HTTP 429); retrying "
                "(Retry-After=%s, retries_remaining=%s)",
                retry_after,
                remaining,
            )
        return super().increment(method, url, response, error, _pool, _stacktrace)


def build_session(
    max_retries: int = DEFAULT_MAX_RETRIES, backoff_factor: float = DEFAULT_BACKOFF
) -> requests.Session:
    """A session that retries rate limits, 5xx and connection errors.

    ``Retry-After`` is honoured up to ``MAX_RETRY_AFTER``; without the header
    urllib3 uses the exponential backoff. So a request waits at most about
    ``max_retries`` minutes on rate limits.
    """
    retries = _RateLimitLoggingRetry(
        total=max_retries,
        backoff_factor=backoff_factor,
        status_forcelist=(429, 500, 502, 503, 504),
        # Every request the connector makes is a read, POST included.
        allowed_methods=frozenset(["GET", "POST"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retries)
    session = requests.Session()
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


def client_headers(api_key: str) -> dict[str, str]:
    """The API key and the headers that identify this connector."""
    return {
        "X-API-Key": api_key,
        "User-Agent": f"{CLIENT_NAME}/{_client_version()}",
        "X-Whisper-Client": CLIENT_NAME,
        "X-Whisper-Client-Version": _client_version(),
    }


def request_failure(target: str, exc: requests.RequestException) -> WhisperClientError:
    """The error for a request that got no response.

    ``requests`` quotes a rejected header value, which here is the API key.
    That text must not reach a log or a work item, so callers also raise
    without chaining the original error.
    """
    if isinstance(exc, requests.exceptions.InvalidHeader):
        return WhisperAuthError(
            "the API key holds characters that a request header cannot carry"
        )
    return WhisperTransportError(f"transport error contacting {target}: {exc}")


def _problem(response: requests.Response) -> tuple[str, str]:
    """``(reason, detail)`` of a problem document, empty strings when absent."""
    try:
        body = response.json()
    except ValueError:
        return "", ""
    if not isinstance(body, dict):
        return "", ""
    reason = str(body.get("reason") or body.get("type") or "")
    return reason, str(body.get("detail") or "")[:500]


def _is_entitlement_reason(reason: str) -> bool:
    return reason.replace("_", "-").lower().endswith("not-entitled")


def _refusal(response: requests.Response) -> WhisperClientError:
    """Turn a 401, 403 or 429 into the error that says what actually happened."""
    status = response.status_code
    reason, detail = _problem(response)
    suffix = f": {detail}" if detail else ""
    if status == 429:
        return WhisperQuotaError(_rate_limit_message(response.headers, detail))
    if status == 403 and _is_entitlement_reason(reason):
        return WhisperEntitlementError(
            f"this API key is not entitled to the requested data{suffix}"
        )
    if status == 403:
        return WhisperAuthError(f"Whisper API refused the request (HTTP 403){suffix}")
    return WhisperAuthError(f"Whisper API rejected the API key (HTTP 401){suffix}")


def _rate_limit_message(headers: Mapping[str, str], detail: str) -> str:
    """Name the limit behind a 429 and when it resets."""
    for limit, prefix in (("daily", "x-dailylimit"), ("hourly", "x-ratelimit")):
        if headers.get(f"{prefix}-remaining") == "0":
            return _spent_message(limit, _epoch_iso(headers.get(f"{prefix}-reset")))
    message = "Whisper API rate-limited (HTTP 429)"
    wait = _retry_after_seconds(headers)
    if wait is not None:
        message += f"; retry after {wait:.0f}s"
    return f"{message}: {detail}" if detail else message


def _epoch_iso(raw: str | None) -> str | None:
    try:
        return datetime.fromtimestamp(int(raw or ""), tz=UTC).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    except (ValueError, OSError, OverflowError):
        logger.warning("ignoring unreadable quota reset time: %r", raw)
        return None


# How an advisory says that the server could not look, as its ``kind``
# (``history-unavailable``) or its ``coverage`` (``plane-not-ready``).
_NOT_ANSWERED = ("-unavailable", "-not-ready", "-not-hosted", "-unattached")


def _raise_if_not_answered(advisories: Any) -> None:
    """Raise when an empty answer does not mean that there is no data."""
    for advisory in advisories if isinstance(advisories, list) else []:
        if not isinstance(advisory, dict):
            continue
        kind = str(advisory.get("kind") or "")
        if _is_entitlement_reason(kind):
            subject = kind.removesuffix("-not-entitled").replace("-", " ")
            raise WhisperEntitlementError(f"this API key is not entitled to {subject}")
        coverage = str(advisory.get("coverage") or "")
        if kind.endswith(_NOT_ANSWERED) or coverage.endswith(_NOT_ANSWERED):
            detail = str(advisory.get("message") or coverage)[:500]
            raise WhisperQueryError(f"Whisper could not answer ({kind}): {detail}")


class WhisperClient:
    """HTTP client for the Whisper graph API.

    Executes Cypher queries with API-key authentication. Retries 5xx,
    429 (rate-limit, honouring ``Retry-After`` when present), and
    transport errors with exponential backoff. Never retries other 4xx.
    """

    def __init__(
        self,
        api_url: str,
        api_key: str,
        timeout: float = DEFAULT_TIMEOUT,
        verify_ssl: bool = True,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_factor: float = DEFAULT_BACKOFF,
    ) -> None:
        if not api_url:
            raise ValueError("api_url is required")
        if not api_key:
            raise ValueError("api_key is required")
        self.api_url = api_url.rstrip("/")
        self._api_key = api_key
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self._session = build_session(max_retries, backoff_factor)

    def _headers(self) -> dict[str, str]:
        return {
            **client_headers(self._api_key),
            # Every query is a read. The API then refuses a procedure that writes.
            "X-Whisper-Read-Only": "true",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def execute_cypher(
        self,
        query: str,
        params: dict[str, Any] | None = None,
    ) -> CypherResult:
        """Execute a Cypher query and return the parsed result.

        Whisper returns a JSON body of shape
        ``{"columns": [...], "rows": [...], "statistics": {...}, "advisories": [...]}``.
        Each row is a dict keyed by RETURN alias. Errors come back as problem
        documents with ``reason`` and ``detail``.
        """
        url = f"{self.api_url}{CYPHER_PATH}"
        payload: dict[str, Any] = {"query": query, "params": params or {}}
        logger.debug(
            "whisper request url=%s param_keys=%s", url, list(payload["params"].keys())
        )

        try:
            response = self._session.post(
                url,
                json=payload,
                headers=self._headers(),
                timeout=self.timeout,
                verify=self.verify_ssl,
            )
        except requests.RequestException as exc:
            raise request_failure("the Whisper API", exc) from None

        if response.status_code in (401, 403, 429):
            raise _refusal(response)
        if response.status_code >= 500:
            raise WhisperTransportError(
                f"Whisper API returned HTTP {response.status_code} after retries"
            )
        if response.status_code >= 400:
            body_snippet = response.text[:500]
            raise WhisperQueryError(
                f"Whisper API query error (HTTP {response.status_code}): {body_snippet}"
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise WhisperQueryError(
                f"Whisper API returned non-JSON body: {exc}"
            ) from exc

        if body.get("success") is False:
            raise WhisperQueryError(
                f"Whisper API returned success=false: {body.get('error', body)!r}"
            )

        rows = body.get("rows", [])
        if not isinstance(rows, list):
            raise WhisperQueryError(
                f"Whisper API returned unexpected 'rows' shape: {type(rows).__name__}"
            )
        columns = body.get("columns") or []
        if not isinstance(columns, list):
            raise WhisperQueryError(
                f"Whisper API returned unexpected 'columns' shape: {type(columns).__name__}"
            )
        if not rows:
            _raise_if_not_answered(body.get("advisories"))
        statistics = body.get("statistics") or {}
        if not isinstance(statistics, dict):
            statistics = {}
        return CypherResult(columns=columns, rows=rows, statistics=statistics)

    def get_quota(self) -> Quota:
        """Read what the key may still spend. The API does not charge for this."""
        return _parse_quota(self.execute_cypher(QUOTA_QUERY).rows)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "WhisperClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
