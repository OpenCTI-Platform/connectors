"""Run the graph lookups of one enrichment inside the key's request quota."""

from typing import Any

from connector.exceptions import (
    WhisperAuthError,
    WhisperClientError,
    WhisperEntitlementError,
    WhisperQuotaError,
    WhisperTransportError,
)
from connector.whisper_client import Quota, WhisperClient

# Consecutive outages after which the remaining lookups are not tried. The
# client has already retried each one, so going on would only block the queue.
_MAX_CONSECUTIVE_OUTAGES = 2


class LookupRun:
    """The lookups of one entity, from quota check to status line.

    Callers ask for lookups in order of importance. One failing lookup does
    not stop the others; the run records what is missing and why. Three things
    do stop it: a rejected key, a spent quota, and a repeated outage.
    """

    def __init__(self, client: WhisperClient, logger: Any, context: dict) -> None:
        self._client = client
        self._logger = logger
        self._context = context
        self._quota = Quota()
        self._charged = 0
        self._outages = 0
        self._answered = 0
        self._stopped: WhisperClientError | None = None
        self._last_error: WhisperClientError | None = None
        self.skipped: list[str] = []
        self.failed: list[str] = []
        self.not_entitled: list[str] = []
        self.execution_ms = 0

    def start(self) -> None:
        """Read the quota. Raises when it is spent or the key is rejected."""
        try:
            self._quota = self._client.get_quota()
        except (WhisperAuthError, WhisperQuotaError) as exc:
            self._log("error", "Whisper enrichment cannot start", error=str(exc))
            raise
        except WhisperClientError as exc:
            # Without the numbers the run still works; the API enforces them.
            self._log("warning", "Whisper quota could not be read", error=str(exc))
            return
        remaining = self._quota.remaining
        if remaining is not None and remaining <= 0:
            message = self._quota.spent_message()
            self._log("error", "Whisper enrichment stopped", error=message)
            raise WhisperQuotaError(message)

    def rows(
        self,
        lookup: str,
        query: str,
        *,
        charged: bool = True,
        contact_data: bool = False,
    ) -> list[dict]:
        """Run one lookup and return its rows, ``[]`` when it did not answer.

        ``charged=False`` marks procedures the API does not count against the
        quota. ``contact_data=True`` marks lookups that need contact data in
        the plan; they are not sent when the plan is known to lack it.
        """
        if self._stopped is not None:
            self.skipped.append(lookup)
            return []
        if contact_data and self._quota.contact_data is False:
            self._not_entitled(lookup, "this API key is not entitled to contact data")
            return []
        remaining = self._quota.remaining
        if charged and remaining is not None and self._charged >= remaining:
            self.skipped.append(lookup)
            return []

        if charged:
            self._charged += 1
        try:
            result = self._client.execute_cypher(query)
        except WhisperEntitlementError as exc:
            self._answered += 1
            self._outages = 0
            self._not_entitled(lookup, str(exc))
            return []
        except WhisperClientError as exc:
            self._record_failure(lookup, exc)
            return []

        self._answered += 1
        self._outages = 0
        elapsed = result.statistics.get("executionTimeMs")
        if isinstance(elapsed, (int, float)):
            self.execution_ms += int(elapsed)
        return [row for row in result.rows if isinstance(row, dict)]

    def finish(self) -> None:
        """Log what was skipped; raise if no lookup answered at all."""
        if self.skipped:
            reason = str(self._stopped) if self._stopped else "request quota is low"
            self._log(
                "warning",
                "Whisper lookups skipped",
                lookups=", ".join(self.skipped),
                reason=reason,
            )
        if self._answered == 0 and self._last_error is not None:
            raise self._last_error

    def status_suffix(self) -> str:
        """What the analyst should know is missing, for the status line."""
        parts: list[str] = []
        if self._stopped is not None:
            parts.append(f"stopped early: {self._stopped}")
        if self.skipped:
            reason = "not run" if self._stopped else "skipped to stay within quota"
            parts.append(f"{reason}: {', '.join(self.skipped)}")
        if self.failed:
            parts.append(f"failed: {', '.join(self.failed)}")
        if self.not_entitled:
            parts.append(f"not in the key's plan: {', '.join(self.not_entitled)}")
        return "".join(f"; {part}" for part in parts)

    def _not_entitled(self, lookup: str, message: str) -> None:
        self.not_entitled.append(lookup)
        self._log(
            "warning", "Whisper lookup not in plan", lookup=lookup, reason=message
        )

    def _record_failure(self, lookup: str, exc: WhisperClientError) -> None:
        self.failed.append(lookup)
        self._last_error = exc
        self._log("error", "Whisper lookup failed", lookup=lookup, error=str(exc))
        if isinstance(exc, (WhisperAuthError, WhisperQuotaError)):
            self._stopped = exc
        elif isinstance(exc, WhisperTransportError):
            self._outages += 1
            if self._outages >= _MAX_CONSECUTIVE_OUTAGES:
                self._stopped = exc

    def _log(self, level: str, message: str, **meta: str) -> None:
        getattr(self._logger, level)(message, {**self._context, **meta})
