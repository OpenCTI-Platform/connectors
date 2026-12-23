"""Client for the ThreatMon External API status update (write side).

Live behaviour this client relies on (ThreatMon External API, December 2026):
    - ``PATCH /v1/incident/status`` with ``{"alarmIds": [codes], "status",
      "remarks"}``; MSSP accounts add ``?customerName=``.
    - 200 with JSON: every sent code is in exactly one of ``updated``,
      ``skipped`` (it already had that status) or ``notFound`` (unknown, passive
      or not visible to the key). Older servers answered an empty 200.
    - 404 ``{"message", "notFound"}`` when none of the codes was found.
    - 400 for a status ThreatMon does not accept; 403 for a wrong key, an unknown
      ``customerName`` or a server IP that is not whitelisted (the body cannot
      tell them apart). A single 401/403 can be transient.
    - The update is idempotent, so 429, 5xx and network errors can be retried
      (the caller's queue does it, later, so the stream is never held).
    - Rate limit: 10 requests per 10 seconds, without ``Retry-After``.
    - Python's default user agents are blocked by Cloudflare (403 1010).
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from connectors_sdk import (
    ApiClientError,
    BaseClientApi,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
)

STATUS_PATH = "/v1/incident/status"
USER_AGENT = "threatmon-opencti-writeback/1.0.0"
RATE_LIMIT = 10
RATE_PERIOD = 10.0  # seconds
RETRY_STATUSES = {408, 429, 500, 502, 503, 504}  # worth trying again later


class ThreatMonAccessError(ApiClientError, ProviderApiAuthorizationError):
    """ThreatMon refused the request (401/403)."""


class ThreatMonConnectionError(ApiClientError, ProviderApiConnectionError):
    """ThreatMon could not be reached, or kept failing after the retries."""


@dataclass
class StatusResult:
    """What ThreatMon did with one status update."""

    updated: list[int] = field(default_factory=list)
    skipped: list[int] = field(default_factory=list)
    not_found: list[int] = field(default_factory=list)


class SlidingWindowThrottle:
    """Allow at most `limit` calls in any `period` seconds."""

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


def _codes(value: Any) -> list[int]:
    codes = []
    for item in value if isinstance(value, list) else []:
        try:
            codes.append(int(item))
        except (TypeError, ValueError):
            continue
    return codes


class ThreatMonStatusClient(BaseClientApi):
    """Set the status of ThreatMon alarms."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        customer_name: str = "",
        timeout: int = 30,
        auth_retry_delay: float = 5.0,
        sleep: Callable[[float], None] = time.sleep,
        throttle: SlidingWindowThrottle | None = None,
    ) -> None:
        """Build the client.

        Args:
            base_url: The External API base URL, without `/v1`.
            api_key: The ThreatMon External API Key.
            customer_name: For MSSP accounts: the sub company of the alarms.
            timeout: The request timeout in seconds.
            auth_retry_delay: Wait before the single retry of a 401/403.
            sleep: Used for every wait (tests replace it).
            throttle: The client-side rate limit (default: 10 per 10 seconds).
        """
        base_url = base_url.rstrip("/")
        if base_url.endswith("/v1"):
            base_url = base_url[: -len("/v1")]
        # One try per call: the write-back queue retries later.
        super().__init__(base_url=base_url, timeout=timeout, max_retries=0)
        self._api_key = api_key
        self._customer_name = customer_name
        self._auth_retry_delay = auth_retry_delay
        self._sleep = sleep
        self._throttle = throttle or SlidingWindowThrottle(
            RATE_LIMIT, RATE_PERIOD, sleep=sleep
        )

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request. Never log them."""
        return {
            "X-COMPANY-API-KEY": self._api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        }

    def set_status(self, code: int, status: str, remarks: str) -> StatusResult:
        """Set one alarm's status.

        Returns what ThreatMon did; a code ThreatMon does not know (or that
        the key cannot see) is in `not_found`, not raised.

        Raises:
            ThreatMonAccessError: 401/403.
            ThreatMonConnectionError: no answer, 429 or 5xx (retry later).
            ApiClientError: any other refusal (e.g. 400 for the status).
        """
        params = {"customerName": self._customer_name} if self._customer_name else {}
        body = {"alarmIds": [code], "status": status, "remarks": remarks}
        response = self._send(params, body)
        if response.status_code in (401, 403):
            # ThreatMon gateways sometimes reject one request with a valid key.
            self._sleep(self._auth_retry_delay)
            response = self._send(params, body)

        status_code = response.status_code
        text = (response.text or "")[:300]
        if 200 <= status_code < 300:  # not response.ok: a 3xx is no success
            answer = self._json(response)
            if not isinstance(answer, dict):  # an empty 200 from an older server
                return StatusResult(updated=[code])
            return StatusResult(
                updated=_codes(answer.get("updated")),
                skipped=_codes(answer.get("skipped")),
                not_found=_codes(answer.get("notFound")),
            )
        if status_code == 404:
            answer = self._json(response)
            if isinstance(answer, dict) and "notFound" in answer:
                return StatusResult(not_found=_codes(answer.get("notFound")) or [code])
        if status_code in (401, 403):
            raise ThreatMonAccessError(
                self._access_hint(status_code, text),
                status_code=status_code,
                response_body=text,
            )
        if status_code in RETRY_STATUSES:
            raise ThreatMonConnectionError(
                f"ThreatMon answered {status_code} on {STATUS_PATH}",
                status_code=status_code,
                response_body=text,
            )
        answer = self._json(response)
        message = answer.get("message") if isinstance(answer, dict) else None
        raise ApiClientError(
            f"ThreatMon refused the status update ({status_code})"
            + (f": {message}" if message else ""),
            status_code=status_code,
            response_body=text,
        )

    def _send(self, params: dict[str, str], body: dict[str, Any]) -> Any:
        """One PATCH. Redirects are not followed: requests would send the key
        to the new host and turn the PATCH into a GET."""
        self._throttle.wait()
        try:
            return self._raw_request(
                "PATCH", STATUS_PATH, params=params, json=body, allow_redirects=False
            )
        except OSError as err:  # requests.RequestException is an OSError
            raise ThreatMonConnectionError(
                f"ThreatMon request failed ({type(err).__name__}) on {STATUS_PATH}"
            ) from err

    @staticmethod
    def _json(response: Any) -> Any:
        try:
            return response.json() if response.content else None
        except ValueError:
            return None

    def _access_hint(self, status: int, body: str) -> str:
        causes = [
            "the External API Key is wrong or was renewed (ThreatMon dashboard, "
            "Settings > Integrations > Settings)",
            "IP whitelisting is on for the account and this server's public IP "
            "address is not whitelisted: send it to support@threatmonit.io",
        ]
        if self._customer_name:
            causes.append(
                "THREATMON_WRITEBACK_CUSTOMER_NAME is not a sub company of this "
                "account (the name is case-sensitive)"
            )
        if "error code: 1010" in body:
            causes.insert(0, "a proxy rewrites the requests (Cloudflare 1010)")
        return (
            f"ThreatMon refused the request ({status}). Possible causes: "
            + "; ".join(causes)
            + "."
        )
