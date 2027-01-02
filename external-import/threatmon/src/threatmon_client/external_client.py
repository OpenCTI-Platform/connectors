"""Client for the ThreatMon External API (alarms).

Live behaviour this client relies on:
    - Header `X-COMPANY-API-KEY`; the default Python user agents are blocked
      by Cloudflare (403 `error code: 1010`), so a custom one is sent.
    - `GET /v1/vulnerabilities/{page}` returns every alarm, 10 per page, as
      `{"totalRecords": N, "data": [...]}`.
    - `lastUpdateStartDate` alone returns the alarms changed at or after the
      date; with `afterAlarmCode` it is a keyset cursor: the alarms strictly
      after `(lastUpdateDate, alarmCode)`, ordered by that pair.
    - 403 has several causes that the body cannot tell apart (a wrong or
      renewed key, an unknown `customerName`, the server IP not whitelisted,
      a gateway outage), so the hint names all of them. A single 403 or 401 can
      be transient: it is retried once after 5 seconds.
    - Rate limit: 10 requests per 10 seconds, without `Retry-After`.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from typing import Any

from connectors_sdk import (
    BaseClientApi,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
)
from connectors_sdk.client.exceptions import ApiClientError
from threatmon_client.taxii_client import (
    USER_AGENT,
    ThreatMonClientMixin,
    ThreatMonInvalidResponseError,
    http_error,
)

AUTH_RETRY_DELAY = 5.0
PAGE_SIZE = 10
RATE_PERIOD = 10.0  # seconds


class SlidingWindowThrottle:
    """Allow at most `limit` calls in any `period` seconds.

    A sliding window, not the fixed window of the SDK limiter: a fixed window
    lets up to twice the limit through around a window boundary, and ThreatMon
    answers that with 429 (without `Retry-After`).
    """

    def __init__(
        self,
        limit: int,
        period: float,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._limit = limit
        self._period = period
        self._clock = clock
        self._sleep = sleep
        self._calls: deque[float] = deque()

    def wait(self) -> None:
        """Block until one more call is allowed, then count it."""
        while True:
            now = self._clock()
            while self._calls and now - self._calls[0] >= self._period:
                self._calls.popleft()
            if len(self._calls) < self._limit:
                self._calls.append(now)
                return
            self._sleep(self._period - (now - self._calls[0]) + 0.05)


class ThreatMonAccessError(ApiClientError, ProviderApiAuthorizationError):
    """ThreatMon refused the External API request (403, or 401 for the subclass)."""


class ThreatMonUnauthorizedError(ThreatMonAccessError, ProviderApiAuthenticationError):
    """ThreatMon did not accept the External API Key (401)."""

    code = ProviderApiAuthenticationError.code


class ThreatMonExternalClient(ThreatMonClientMixin, BaseClientApi):
    """Read the ThreatMon alarms."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        customer_name: str = "",
        timeout: int = 60,
        max_retries: int = 4,
        backoff_factor: float = 2.0,
        auth_retry_delay: float = AUTH_RETRY_DELAY,
        rate_limit: int | None = 10,
    ) -> None:
        """Build the client.

        Args:
            base_url: The External API base URL, without `/v1`.
            api_key: The ThreatMon External API Key.
            customer_name: For MSSP accounts: the sub company to read.
            timeout: The request timeout in seconds.
            max_retries: Retries of 429, 5xx and network errors (GET only).
            backoff_factor: Exponential backoff factor between retries.
            auth_retry_delay: Wait before the single retry of a 401/403.
            rate_limit: Requests allowed in any 10 seconds (ThreatMon allows 10),
                or None for no client-side limit.
        """
        base_url = base_url.rstrip("/")
        if base_url.endswith("/v1"):
            base_url = base_url[: -len("/v1")]
        super().__init__(
            base_url=base_url,
            timeout=timeout,
            max_retries=max_retries,
            backoff_factor=backoff_factor,
        )
        self._throttle = (
            SlidingWindowThrottle(rate_limit, RATE_PERIOD) if rate_limit else None
        )
        self._api_key = api_key
        self._customer_name = customer_name
        self._auth_retry_delay = auth_retry_delay

    def _raw_request(self, method: str, path: str, **kwargs: Any) -> Any:
        if self._throttle:
            self._throttle.wait()
        return super()._raw_request(method, path, **kwargs)

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request. Never log them."""
        return {
            "X-COMPANY-API-KEY": self._api_key,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }

    def get_alarms_page(
        self,
        updated_since: str,
        after_code: int | None = None,
        page: int = 0,
    ) -> list[dict[str, Any]]:
        """Return one page of alarms changed since `updated_since`.

        Args:
            updated_since: ISO 8601 UTC date (`lastUpdateStartDate`).
            after_code: The keyset tie-breaker (`afterAlarmCode`).
            page: The 0-based page number.
        """
        params: dict[str, Any] = {"lastUpdateStartDate": updated_since}
        if after_code is not None:
            params["afterAlarmCode"] = after_code
        body = self._get_json(f"/v1/vulnerabilities/{page}", params)
        data = body.get("data") if isinstance(body, dict) else None
        return [alarm for alarm in data or [] if isinstance(alarm, dict)]

    def check_access(self) -> dict[str, Any]:
        """A cheap call that proves the key works (alarm counts by status)."""
        body = self._get_json("/v1/alarm/status", {})
        return body if isinstance(body, dict) else {}

    def _get_json(self, path: str, params: dict[str, Any]) -> Any:
        if self._customer_name:
            params = {**params, "customerName": self._customer_name}
        # Redirects are not followed: requests keeps the X-COMPANY-API-KEY
        # header (it only strips Authorization) on a redirect to another host.
        response = self._raw_request("GET", path, params=params, allow_redirects=False)
        if response.status_code in (401, 403):
            # ThreatMon gateways sometimes reject one request with a valid key.
            time.sleep(self._auth_retry_delay)
            response = self._raw_request(
                "GET", path, params=params, allow_redirects=False
            )
        status = response.status_code
        if 200 <= status < 300:  # not response.ok: a 3xx is no success
            try:
                return response.json()
            except ValueError as err:
                raise ThreatMonInvalidResponseError(
                    "ThreatMon returned a non-JSON answer", status_code=status
                ) from err
        body = (response.text or "")[:300]
        if status in (401, 403):
            error = (
                ThreatMonUnauthorizedError if status == 401 else ThreatMonAccessError
            )
            raise error(
                self._access_hint(status, body), status_code=status, response_body=body
            )
        raise http_error(
            status, f"ThreatMon External API request failed ({status}) on {path}", body
        )

    def _access_hint(self, status: int, body: str) -> str:
        causes = [
            "the External API Key is wrong or was renewed (ThreatMon dashboard, "
            "Settings > Integrations > Settings)",
            "IP whitelisting is on for the account and this server's public IP "
            "address is not whitelisted: send it to support@threatmonit.io",
        ]
        if self._customer_name:
            causes.append(
                "THREATMON_CUSTOMER_NAME is not a sub company of this account "
                "(the name is case-sensitive)"
            )
        if "error code: 1010" in body:
            causes.insert(0, "a proxy rewrites the requests (Cloudflare 1010)")
        return (
            f"ThreatMon refused the request ({status}). Possible causes: "
            + "; ".join(causes)
            + "."
        )
