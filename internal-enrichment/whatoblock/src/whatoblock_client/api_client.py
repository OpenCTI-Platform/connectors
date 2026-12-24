"""HTTP client for the whatoblock IP Intelligence API, single address lookups."""

import hashlib
import json
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

import requests
from connectors_sdk import BaseClientApi
from pydantic import ValidationError
from whatoblock_client.models import IPAnswer

VERSION = "1.0.0"
VERDICTS = {"malicious", "suspicious", "known_service", "not_seen"}
# A `429 rate_limited` answer (Retry-After 1 s when it has none) and a `503` with
# a Retry-After are retried once when the wait is this short. A `429
# quota_exhausted` is never retried: it lasts until the reset. A 5xx without
# Retry-After (an error page in front of the API) is not retried.
MAX_RETRY_WAIT = 60
# An answer for one address is a few kilobytes: a longer body is not read.
MAX_BODY_BYTES = 1024 * 1024
# After a refused key no request is sent with it for a while (seconds): repeated
# refused keys can block the client address for a while, and automatic
# enrichment sends one lookup per new address. A `quota_exhausted`, and a
# `rate_limited` with a Retry-After over MAX_RETRY_WAIT (the hourly limit), are
# held for that long, at most 15 minutes, so a raised limit is seen soon.
HOLD_UNAUTHORIZED = 300
HOLD_QUOTA_MAX = 900
# For the whole process, by SHA-256 of the key: (monotonic time until which no
# request is sent, the error the API gave).
_held_keys: dict[str, tuple[float, "WhatoblockError"]] = {}
_held_keys_lock = threading.Lock()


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
    The API key goes in the `X-API-Key` header, never in the URL. Redirects are
    not followed: requests would send the header to the new location, also on
    another host.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout: int = 30,
        sleep: Callable[[float], Any] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create the client.

        Args:
            base_url: The IP Intelligence API base URL.
            api_key: The whatoblock API key.
            timeout: Timeout of one request, in seconds.
            sleep: Waits before a retry (replaced in the tests).
            clock: Monotonic time for the hold of a refused key (replaced in
                the tests).
        """
        super().__init__(base_url=base_url, timeout=timeout, max_retries=0)
        self._api_key = api_key
        self._key_digest = hashlib.sha256(api_key.encode()).hexdigest()
        self._sleep = sleep
        self._clock = clock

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

        Every attempt carries the same `Idempotency-Key`, so a lookup the API
        counted before a retry is not counted again.

        Args:
            ip: A single IPv4 or IPv6 address.

        Returns:
            The answer, with one of the four verdicts.

        Raises:
            WhatoblockError: When the API gives no usable answer, or refused
                this key a short time ago (then nothing is sent).
        """
        self._check_hold()
        path = f"/v1/ip/{ip}"
        headers = {"Idempotency-Key": uuid.uuid4().hex}
        for attempt in (1, 2):
            try:
                response = self._raw_request(
                    "GET", path, headers=headers, allow_redirects=False, stream=True
                )
                body = _read_body(response)
            except requests.RequestException as err:
                # Resent once only when the connection could not be opened. After
                # a read timeout or a connection dropped once the request was
                # sent, the API may have counted the lookup: not resent.
                if attempt == 1 and _resendable(err):
                    continue
                raise WhatoblockError(_unreachable(err, self._timeout)) from err

            if response.status_code == 200:
                return _answer(body)
            if 300 <= response.status_code < 400:
                raise WhatoblockError(
                    f"whatoblock API answered {response.status_code}, a redirect, "
                    "not followed: check WHATOBLOCK_API_BASE_URL",
                    status=response.status_code,
                )

            code, message = _error(body)
            retry_after = _retry_after(response)
            if response.status_code == 429 and code == "rate_limited":
                wait = retry_after or 1
            else:
                wait = retry_after
            retryable = (response.status_code == 429 and code == "rate_limited") or (
                response.status_code == 503 and retry_after is not None
            )
            if attempt == 1 and retryable and wait and wait <= MAX_RETRY_WAIT:
                self._sleep(wait)
                continue
            status = f"{response.status_code} {code}" if code else response.status_code
            error = WhatoblockError(
                f"whatoblock API answered {status}: {message}",
                status=response.status_code,
                code=code,
            )
            self._hold(error, retry_after or 1)
            raise error
        raise AssertionError("unreachable")  # pragma: no cover

    def _check_hold(self) -> None:
        """Fail without a request while the key is held after a refusal."""
        with _held_keys_lock:
            until, error = _held_keys.get(self._key_digest, (0.0, None))
        if error is not None and until > self._clock():
            raise WhatoblockError(
                f"{error} (answer to an earlier lookup with this key, "
                "no request sent)",
                status=error.status,
                code=error.code,
            )

    def _hold(self, error: WhatoblockError, retry_after: int) -> None:
        """Hold the key after a `401`, or a `429` that asks for a long wait."""
        if error.status == 401:
            hold = HOLD_UNAUTHORIZED
        elif error.status == 429 and (
            error.code == "quota_exhausted"
            or (error.code == "rate_limited" and retry_after > MAX_RETRY_WAIT)
        ):
            hold = min(retry_after, HOLD_QUOTA_MAX)
        else:
            return
        with _held_keys_lock:
            _held_keys[self._key_digest] = (self._clock() + hold, error)


def _read_body(response: requests.Response) -> bytes:
    """The body of the answer, read up to `MAX_BODY_BYTES`."""
    body = bytearray()
    try:
        for chunk in response.iter_content(chunk_size=64 * 1024):
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                raise WhatoblockError(
                    f"whatoblock API answered {response.status_code} with a body "
                    f"over {MAX_BODY_BYTES} bytes, not read",
                    status=response.status_code,
                )
    finally:
        response.close()
    return bytes(body)


def _json(body: bytes) -> Any:
    """The body as JSON. Raises `ValueError` when it is none, or nested too deep to read."""
    try:
        return json.loads(body.decode("utf-8"))
    except RecursionError as err:
        raise ValueError("JSON nested too deep") from err


def _answer(raw: bytes) -> IPAnswer:
    try:
        body = _json(raw)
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


def _error(raw: bytes) -> tuple[str | None, str]:
    try:
        body = _json(raw)
    except ValueError:
        return None, "no JSON body"
    if not isinstance(body, dict):
        return None, "no JSON body"
    return body.get("code") or body.get("error"), body.get("message", "")


def _causes(err: BaseException) -> list[BaseException]:
    """The error and what it wraps: urllib3's errors inside requests' errors."""
    found: list[BaseException] = []
    pending: list[object] = [err]
    while pending:
        item = pending.pop()
        if not isinstance(item, BaseException) or item in found:
            continue
        found.append(item)
        pending += [getattr(item, "reason", None), item.__cause__, item.__context__]
        pending += list(item.args)
    return found


def _wraps(err: BaseException, *names: str) -> bool:
    """Whether the error or what it wraps is one of urllib3's errors `names` (or a subclass)."""
    return any(
        klass.__name__ in names
        for cause in _causes(err)
        for klass in type(cause).__mro__
    )


def _is_read_timeout(err: requests.RequestException) -> bool:
    # With retries off, urllib3 reports a read timeout as a ConnectionError
    # around a ReadTimeoutError, before the headers inside a MaxRetryError, while
    # reading the body directly.
    return isinstance(err, requests.ReadTimeout) or _wraps(err, "ReadTimeoutError")


def _resendable(err: requests.RequestException) -> bool:
    """Whether the connection could not be opened, so the request surely did not reach the API.

    A connect timeout, a refused connection or a name that does not resolve. A
    connection that drops after the request was sent is not resendable: the API
    may have counted the lookup.
    """
    if isinstance(err, requests.ConnectTimeout):
        return True
    if not isinstance(err, requests.ConnectionError) or _is_read_timeout(err):
        return False
    # NameResolutionError is a NewConnectionError in urllib3 2.
    return _wraps(err, "NewConnectionError", "ConnectTimeoutError")


def _unreachable(err: requests.RequestException, timeout: int) -> str:
    if isinstance(err, requests.Timeout) or _is_read_timeout(err):
        return f"whatoblock API did not answer within {timeout} seconds"
    return f"whatoblock API not reachable: {type(err).__name__}"


def _retry_after(response: requests.Response) -> int | None:
    """The Retry-After in seconds (at least 1), or `None` when there is none."""
    try:
        return max(int(response.headers["Retry-After"]), 1)
    except (KeyError, TypeError, ValueError):
        return None
