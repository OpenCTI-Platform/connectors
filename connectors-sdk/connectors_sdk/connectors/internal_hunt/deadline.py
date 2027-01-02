"""The time a hunt has, and whether it is still wanted."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from connectors_sdk.connectors.internal_hunt.exceptions import (
    HuntCancelledError,
    HuntQueryTimeoutError,
    HuntTimeLimitError,
)
from connectors_sdk.connectors.internal_hunt.models import HuntLimits, HuntPeriod

CANCEL_CHECK_SECONDS = 15


class HuntDeadline:
    """The time one query has: its own limit, or what is left to the hunt if shorter."""

    def __init__(self, search: HuntSearch, seconds: float) -> None:
        """Start the time of a query."""
        self._search = search
        self._expires_at = search.clock() + seconds

    def remaining(self) -> float:
        """Return the seconds left.

        Raises:
            HuntCancelledError: If the hunt was cancelled.
            HuntTimeLimitError: If the hunt has no time left.
            HuntQueryTimeoutError: If the query has no time left.
        """
        self._search.check()
        left = self._expires_at - self._search.clock()
        if left <= 0:
            raise HuntQueryTimeoutError(
                "The search took longer than the time allowed for one query."
            )
        return min(left, self._search.remaining())

    def sleep(self, seconds: float) -> None:
        """Wait, without going past the deadline."""
        self._search.sleeper(min(seconds, self.remaining()))


class HuntSearch:
    """One hunt being searched: its period, its limits and the time it has left.

    Args:
        period: The period to search.
        limits: The limits to respect.
        is_cancelled: Asks OpenCTI whether the hunt was cancelled.
        clock: Monotonic clock (injectable for tests).
        sleeper: Sleep function (injectable for tests).
    """

    def __init__(
        self,
        period: HuntPeriod,
        limits: HuntLimits,
        is_cancelled: Callable[[], bool] = lambda: False,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], Any] = time.sleep,
    ) -> None:
        """Start the time of the hunt."""
        self.period = period
        self.limits = limits
        self.clock = clock
        self.sleeper = sleeper
        self.queries = 0
        self.is_cancelled = is_cancelled
        self._expires_at = clock() + limits.run_seconds
        self._cancel_checked_at: float | None = None

    def remaining(self) -> float:
        """Return the seconds left to the hunt."""
        return self._expires_at - self.clock()

    def check(self) -> None:
        """Stop a hunt that was cancelled or used all its time.

        Raises:
            HuntCancelledError: If the hunt was cancelled.
            HuntTimeLimitError: If the hunt has no time left.
        """
        now = self.clock()
        if (
            self._cancel_checked_at is None
            or now - self._cancel_checked_at >= CANCEL_CHECK_SECONDS
        ):
            self._cancel_checked_at = now
            if self.is_cancelled():
                raise HuntCancelledError
        if self.remaining() <= 0:
            raise HuntTimeLimitError(
                "Not searched: the hunt reached the time allowed for one run."
            )

    def start_query(self) -> HuntDeadline:
        """Count one more query and start its time."""
        self.queries += 1
        return HuntDeadline(self, self.limits.query_seconds)
