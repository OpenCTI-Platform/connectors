"""The status changes waiting to be sent to ThreatMon, and the worker sending them.

The stream callback only queues a change and returns: a ThreatMon call can take
longer than pycti allows a callback (its StreamAlive watchdog stops the
connector after 45 seconds without stream activity), and a failed change must
be retried later without holding the stream.

- One job per alarm: a newer change replaces a pending one, so a retry never
  overwrites a later analyst decision.
- Transient failures (429, 5xx, network, 401/403) are retried with a growing
  delay (10 s doubling up to 5 minutes) for at most `max_age` (1 hour).
- A change ThreatMon refuses (e.g. 400) is not retried.
- Errors are logged and reported to OpenCTI (connector errors).
- The queue lives in memory: changes still pending when the connector stops
  are lost (each was logged and reported as a failure first).
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from connectors_sdk import ApiClientError
from threatmon_client import ThreatMonRetryableError

FIRST_RETRY_DELAY = 10.0
MAX_RETRY_DELAY = 300.0
MAX_AGE = 3600.0


@dataclass
class StatusJob:
    """One alarm status change to send."""

    code: int
    status: str
    remarks: str
    meta: dict[str, Any] = field(default_factory=dict)
    queued_at: float = 0.0
    next_try: float = 0.0
    tries: int = 0


ReportError = Callable[[str, str, int], None]


class WritebackQueue:
    """Send queued status changes to ThreatMon, retrying transient failures."""

    def __init__(
        self,
        client: Any,
        logger: Any,
        report_error: ReportError,
        clock: Callable[[], float] = time.monotonic,
        max_age: float = MAX_AGE,
    ) -> None:
        self._client = client
        self._logger = logger
        self._report_error = report_error
        self._clock = clock
        self._max_age = max_age
        self._jobs: OrderedDict[int, StatusJob] = OrderedDict()
        self._lock = threading.Condition()
        self._thread: threading.Thread | None = None
        self._stopping = False

    # --- producer side (stream thread) ---

    def submit(self, job: StatusJob) -> None:
        """Queue a change; it replaces a pending change of the same alarm."""
        now = self._clock()
        job.queued_at = job.next_try = now
        with self._lock:
            if job.code in self._jobs:
                self._logger.info(
                    "Replacing a pending ThreatMon status change by a newer one",
                    meta={**job.meta, "replaced": self._jobs[job.code].status},
                )
            self._jobs[job.code] = job
            self._jobs.move_to_end(job.code)
            self._lock.notify()
        if self._thread is None:  # not started (tests): send now
            self.run_due()

    def cancel(self, code: int, meta: dict[str, Any]) -> None:
        """Drop a pending change: the analyst moved on to an unmapped status."""
        with self._lock:
            job = self._jobs.pop(code, None)
        if job is not None:
            self._logger.info(
                "Pending ThreatMon status change cancelled by a newer, unmapped "
                "workflow status",
                meta={**meta, "cancelled": job.status},
            )

    def pending(self) -> list[StatusJob]:
        with self._lock:
            return list(self._jobs.values())

    # --- worker side ---

    def start(self) -> None:
        """Send the queued changes in a background thread."""
        self._thread = threading.Thread(
            target=self._loop, name="threatmon-writeback", daemon=True
        )
        self._thread.start()

    def stop(self) -> None:
        with self._lock:
            self._stopping = True
            self._lock.notify()
        for job in self.pending():
            self._logger.warning(
                "Connector stopping: this status change was not sent to ThreatMon",
                meta={**job.meta, "alarm_code": job.code, "status": job.status},
            )

    def _loop(self) -> None:
        while True:
            with self._lock:
                if self._stopping:
                    return
                wait = self._seconds_to_next_job()
                if wait > 0:
                    self._lock.wait(timeout=min(wait, 60.0))
                    continue
            try:
                self.run_due()
            except Exception as err:  # noqa: BLE001 (the worker must keep going)
                self._logger.error(
                    "ThreatMon write-back worker error",
                    meta={"error": str(err), "error_type": type(err).__name__},
                )
                time.sleep(1)

    def _seconds_to_next_job(self) -> float:
        if not self._jobs:
            return 60.0
        return min(job.next_try for job in self._jobs.values()) - self._clock()

    def run_due(self) -> None:
        """Send every change that is due now (one at a time, in queue order)."""
        while True:
            with self._lock:
                now = self._clock()
                job = next((j for j in self._jobs.values() if j.next_try <= now), None)
            if job is None:
                return
            self._send(job)

    def _send(self, job: StatusJob) -> None:
        meta = {**job.meta, "alarm_code": job.code, "status": job.status}
        job.tries += 1
        try:
            result = self._client.set_status(job.code, job.status, job.remarks)
        except ThreatMonRetryableError as err:
            self._retry_or_give_up(job, err, meta)
            return
        except ApiClientError as err:
            self._done(job)
            self._fail(err, "ThreatMon refused the status change", meta)
            return
        except Exception as err:  # noqa: BLE001 (a bug must not retry forever)
            self._done(job)
            self._fail(err, "ThreatMon write-back failed, change dropped", meta)
            return
        self._done(job)
        if job.code in result.updated:
            self._logger.info("ThreatMon alarm status updated", meta=meta)
        elif job.code in result.skipped:
            self._logger.info("ThreatMon alarm already had this status", meta=meta)
        else:
            self._logger.warning(
                "ThreatMon alarm not updated: not found, passive or not visible "
                "to this API key",
                meta=meta,
            )

    def _done(self, job: StatusJob) -> None:
        with self._lock:
            if self._jobs.get(job.code) is job:  # not replaced in the meantime
                del self._jobs[job.code]

    def _retry_or_give_up(
        self, job: StatusJob, err: ApiClientError, meta: dict[str, Any]
    ) -> None:
        now = self._clock()
        delay = min(MAX_RETRY_DELAY, FIRST_RETRY_DELAY * 2 ** (job.tries - 1))
        if now + delay - job.queued_at > self._max_age:
            self._done(job)
            self._fail(
                err,
                "ThreatMon status change given up after retrying for an hour; "
                "change the workflow status again in OpenCTI to resend it",
                meta,
            )
            return
        with self._lock:
            if self._jobs.get(job.code) is job:
                job.next_try = now + delay
        self._fail(
            err,
            f"ThreatMon status change failed, retrying in {int(delay)} seconds",
            meta,
            level="warning",
        )

    def _fail(
        self,
        err: Exception,
        message: str,
        meta: dict[str, Any],
        level: str = "error",
    ) -> None:
        detail = str(err) or "no details"
        getattr(self._logger, level)(
            message,
            meta={**meta, "error": detail, "error_type": type(err).__name__},
        )
        code = getattr(err, "code", None)
        criticity = getattr(err, "criticity", None)
        if not isinstance(code, str):
            # Not a standardized error (e.g. a bug): name its type.
            code, criticity = "api.unknown", 40
            detail = f"{type(err).__name__}: {detail}"
        try:
            self._report_error(
                code,
                f"Alarm {meta.get('alarm_code')}: {message}: {detail}",
                int(criticity),
            )
        except Exception:  # noqa: BLE001 (reporting must never break the worker)
            pass
