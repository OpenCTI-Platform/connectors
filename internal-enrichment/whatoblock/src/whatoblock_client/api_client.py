"""HTTP client for the whatoblock IP Intelligence API, single address lookups."""

import time
from collections.abc import Callable
from typing import Any

import requests
from connectors_sdk import BaseClientApi
from pydantic import ValidationError
from whatoblock_client.models import IPAnswer

VERSION = "1.0.0"
VERDICTS = {"malicious", "suspicious", "known_service", "not_seen"}
# A `429 rate_limited` or `503` answer is retried once when its Retry-After is
# this short. A `429 quota_exhausted` is never retried: it lasts until the reset.
MAX_RETRY_WAIT = 60


class WhatoblockError(Exception):
    """The API gave no usable answer, so the address was not checked."""

    def __init__(
        self, message: str, status: int | None = None, code: str | None = None
    ) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class WhatoblockClient(BaseClientApi):
    """Client for `GET /v1/ip/{ip}` of the IP Intelligence API.

    `BaseClientApi` retries are turned off (`max_retries=0`): urllib3 would
    follow the Retry-After of a `429 quota_exhausted`, which runs to the next
    reset, often hours away. `lookup()` retries what is worth retrying itself.
    The API key goes in the `X-API-Key` header, never in the URL.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout: int = 30,
        sleep: Callable[[float], Any] = time.sleep,
    ) -> None:
        """Create the client.

        Args:
            base_url: The IP Intelligence API base URL.
            api_key: The whatoblock API key.
            timeout: Timeout of one request, in seconds.
            sleep: Waits before a retry (replaced in the tests).
        """
        super().__init__(base_url=base_url, timeout=timeout, max_retries=0)
        self._api_key = api_key
        self._sleep = sleep

    @property
    def session_headers(self) -> dict[str, str]:
        """The headers of every request. Never log them: they hold the API key."""
        return {
            "X-API-Key": self._api_key,
            "Accept": "application/json",
            "User-Agent": f"whatoblock-opencti/{VERSION}",
        }

    def lookup(self, ip: str) -> IPAnswer:
        """Look up one address.

        Args:
            ip: A single IPv4 or IPv6 address.

        Returns:
            The answer, with one of the four verdicts.

        Raises:
            WhatoblockError: When the API gives no usable answer.
        """
        path = f"/v1/ip/{ip}"
        for attempt in (1, 2):
            try:
                response = self._raw_request("GET", path)
            except requests.RequestException as err:
                # A reused connection can drop before the answer arrives. A GET
                # is safe to resend.
                if attempt == 1:
                    continue
                raise WhatoblockError(_unreachable(err, self._timeout)) from err

            if response.status_code == 200:
                return _answer(response)

            code, message = _error(response)
            wait = _retry_after(response)
            retryable = (
                response.status_code == 429 and code == "rate_limited"
            ) or response.status_code == 503
            if attempt == 1 and retryable and wait <= MAX_RETRY_WAIT:
                self._sleep(wait)
                continue
            status = f"{response.status_code} {code}" if code else response.status_code
            raise WhatoblockError(
                f"whatoblock API answered {status}: {message}",
                status=response.status_code,
                code=code,
            )
        raise AssertionError("unreachable")  # pragma: no cover


def _answer(response: requests.Response) -> IPAnswer:
    try:
        body = response.json()
    except ValueError as err:
        raise WhatoblockError("whatoblock API answered 200 without JSON") from err
    if not isinstance(body, dict) or body.get("verdict") not in VERDICTS:
        raise WhatoblockError("whatoblock API answered 200 without a verdict")
    try:
        return IPAnswer.model_validate(body)
    except ValidationError as err:
        fields = ", ".join(
            ".".join(str(part) for part in error["loc"]) for error in err.errors()
        )
        raise WhatoblockError(
            f"whatoblock API answered 200 with unexpected values in: {fields}"
        ) from err


def _error(response: requests.Response) -> tuple[str | None, str]:
    try:
        body = response.json()
    except ValueError:
        return None, "no JSON body"
    if not isinstance(body, dict):
        return None, "no JSON body"
    return body.get("code") or body.get("error"), body.get("message", "")


def _unreachable(err: requests.RequestException, timeout: int) -> str:
    # With retries off, urllib3 reports a read timeout as a ConnectionError
    # around a ReadTimeoutError.
    reason = getattr(err.args[0], "reason", None) if err.args else None
    if isinstance(err, requests.Timeout) or type(reason).__name__ == "ReadTimeoutError":
        return f"whatoblock API did not answer within {timeout} seconds"
    return f"whatoblock API not reachable: {type(err).__name__}"


def _retry_after(response: requests.Response) -> int:
    try:
        return max(int(response.headers.get("Retry-After", "1")), 1)
    except ValueError:
        return 1
