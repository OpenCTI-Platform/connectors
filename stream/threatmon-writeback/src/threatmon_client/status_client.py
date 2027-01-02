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
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
)

STATUS_PATH = "/v1/incident/status"
USER_AGENT = "threatmon-opencti-writeback/1.0.0"
RATE_LIMIT = 10
RATE_PERIOD = 10.0  # seconds


class ThreatMonRetryableError(ApiClientError):
    """A failure worth trying again later (the update is idempotent).

    The subclasses carry the SDK error code shown on the connector page.
    """


class ThreatMonAccessError(ThreatMonRetryableError, ProviderApiAuthorizationError):
    """ThreatMon refused the request (403): key, IP whitelist or customerName.

    Retried: a renewed key or a whitelisted IP fixes it without a restart.
    """


class ThreatMonAuthenticationError(
    ThreatMonAccessError, ProviderApiAuthenticationError
):
    """ThreatMon did not accept the key (401)."""

    code = ProviderApiAuthenticationError.code


class ThreatMonConnectionError(ThreatMonRetryableError, ProviderApiConnectionError):
    """ThreatMon could not be reached."""


class ThreatMonTimeoutError(ThreatMonRetryableError, ProviderApiTimeoutError):
    """ThreatMon answered 408."""


class ThreatMonRateLimitError(ThreatMonRetryableError, ProviderApiRateLimitError):
    """ThreatMon answered 429."""


class ThreatMonServerError(ThreatMonRetryableError, ProviderApiServerError):
    """ThreatMon answered with a 5xx error."""


class ThreatMonInvalidResponseError(
    ThreatMonRetryableError, ProviderApiInvalidResponseError
):
    """A success status without a readable acknowledgement."""


RESULT_KEYS = ("updated", "skipped", "notFound")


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
            ThreatMonRetryableError: worth retrying later: 401/403
                (`ThreatMonAccessError`), 408, 429, 5xx, no answer, or a
                success status without a readable acknowledgement.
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
            return self._result(response, code, status_code, text)
        if status_code == 404:
            answer = self._json(response)
            if isinstance(answer, dict) and "notFound" in answer:
                return StatusResult(not_found=_codes(answer.get("notFound")) or [code])
        error = self._retryable_error(status_code, text)
        if error is not None:
            raise error
        answer = self._json(response)
        message = answer.get("message") if isinstance(answer, dict) else None
        raise ApiClientError(
            f"ThreatMon refused the status update ({status_code})"
            + (f": {message}" if message else ""),
            status_code=status_code,
            response_body=text,
        )

    def _result(
        self, response: Any, code: int, status_code: int, text: str
    ) -> StatusResult:
        """Read the acknowledgement of a 2xx answer."""
        if not (response.content or b"").strip():
            # The empty 200 of older servers: the update was applied.
            return StatusResult(updated=[code])
        answer = self._json(response)
        if not isinstance(answer, dict) or not any(k in answer for k in RESULT_KEYS):
            raise ThreatMonInvalidResponseError(
                f"ThreatMon answered {status_code} on {STATUS_PATH} without a "
                "readable acknowledgement",
                status_code=status_code,
                response_body=text,
            )
        return StatusResult(
            updated=_codes(answer.get("updated")),
            skipped=_codes(answer.get("skipped")),
            not_found=_codes(answer.get("notFound")),
        )

    def _retryable_error(
        self, status_code: int, text: str
    ) -> ThreatMonRetryableError | None:
        """The typed error of a status worth retrying later, else None."""
        kwargs: dict[str, Any] = {"status_code": status_code, "response_body": text}
        if status_code == 401:
            return ThreatMonAuthenticationError(
                self._access_hint(status_code, text), **kwargs
            )
        if status_code == 403:
            return ThreatMonAccessError(self._access_hint(status_code, text), **kwargs)
        message = f"ThreatMon answered {status_code} on {STATUS_PATH}"
        if status_code == 408:
            return ThreatMonTimeoutError(message, **kwargs)
        if status_code == 429:
            return ThreatMonRateLimitError(message, **kwargs)
        if 500 <= status_code < 600:
            return ThreatMonServerError(message, **kwargs)
        return None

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
