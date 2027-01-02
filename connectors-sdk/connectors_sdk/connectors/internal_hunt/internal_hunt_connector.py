"""Base class of the hunt connectors."""

from __future__ import annotations

import time
import traceback
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

import requests
from connectors_sdk.connectors.internal_hunt.deadline import HuntSearch
from connectors_sdk.connectors.internal_hunt.exceptions import (
    HuntAccessError,
    HuntCancelledError,
    HuntError,
    HuntTimeLimitError,
)
from connectors_sdk.connectors.internal_hunt.models import (
    HuntFinding,
    HuntLimits,
    HuntRequest,
    HuntRule,
)

if TYPE_CHECKING:
    from pycti import OpenCTIConnectorHelper

REPORT_MUTATION = """
mutation HuntExecutionReport($id: ID!, $input: HuntExecutionReportInput!) {
  huntExecutionReport(id: $id, input: $input)
}
"""
REPORT_ATTEMPTS = 6
REPORT_RETRY_SECONDS = 10
SIGMA = "sigma"
# After these, no other search can succeed.
FATAL_ERRORS = (HuntAccessError, HuntTimeLimitError)
UNEXPECTED_ERROR = "The connector failed unexpectedly: see its logs."


class InternalHuntConnector(ABC):
    """Answers the hunts of OpenCTI for one security platform.

    OpenCTI sends two kinds of request: prepare, which translates the rules and
    searches nothing, and run, which searches. Each gets one report that covers
    every item asked. A search that failed is reported as failed: it is never
    mistaken for "not seen".

    A connector says how its platform is searched, with `translate_sigma`,
    `search_values`, `search_rule` and, if it can, `find_examples`. They raise a
    `HuntError` whose message analysts will read.

    Values, queries, hosts and secrets are never logged.

    Attributes:
        query_language: The language of the queries, as OpenCTI names it
            (`logscale`, `spl`...). Rules written in it are run unchanged.
        batch_size: How many values of one kind `search_values` gets at once.
    """

    query_language: str
    batch_size: int = 50

    def __init__(self, helper: OpenCTIConnectorHelper, retention_days: int) -> None:
        """Initialize the connector.

        Args:
            helper: The OpenCTI helper, registered as an `INTERNAL_HUNT` connector.
            retention_days: The shortest retention of the data searched.
        """
        self.helper = helper
        self.logger = helper.connector_logger
        self.retention_days = retention_days

    # What a connector implements

    @property
    @abstractmethod
    def index(self) -> str:
        """What is searched in the platform: an index, a repository..."""

    @abstractmethod
    def fields_of(self, kind: str) -> list[str]:
        """Return the fields searched for a kind of value: none if it is not supported."""

    @abstractmethod
    def translate_sigma(self, content: str) -> str:
        """Return the query of a Sigma rule."""

    @abstractmethod
    def search_values(
        self, kind: str, values: list[str], search: HuntSearch
    ) -> Iterable[tuple[str, HuntFinding]]:
        """Search values of one kind. Yield each value with what was found of it.

        A value that is not yielded is reported as failed.
        """

    @abstractmethod
    def search_rule(self, query: str, search: HuntSearch) -> HuntFinding:
        """Run the approved query of a rule, unchanged."""

    def find_examples(  # noqa: B027 - optional
        self, finding: HuntFinding, search: HuntSearch
    ) -> None:
        """Add a few events to a value that was seen. Called once all is searched."""

    # What is common to every platform

    def start(self) -> None:
        """Wait for the hunts of OpenCTI."""
        self.helper.listen(message_callback=self.process_message)

    def process_message(self, data: dict[str, Any]) -> str:
        """Answer one request. Return the message of the work, which names nothing."""
        request = HuntRequest.model_validate(data)
        work_id = self.helper.work_id
        started = time.monotonic()
        self.logger.info(
            "[HUNT] Request received",
            {
                "run_id": request.run_id,
                "mode": request.mode,
                "values": len(request.values),
                "rules": len(request.rules),
                "days": request.period.days,
            },
        )
        report: dict[str, Any] = {}
        if request.mode == "prepare":
            report["items"] = [self._prepare(rule) for rule in request.rules]
        else:
            search = HuntSearch(
                request.period, request.limits, lambda: self._is_cancelled(work_id)
            )
            try:
                report["items"] = self._run(request, search)
            except HuntCancelledError:
                self.logger.info("[HUNT] Cancelled", {"run_id": request.run_id})
                return "Hunt cancelled"
            report["requests"] = search.queries
            kinds = dict.fromkeys(value.kind for value in request.values)
            report["fields"] = [
                {"kind": kind, "fields": self.fields_of(kind)}
                for kind in kinds
                if self.fields_of(kind)
            ]
        failed = [item for item in report["items"] if item["status"] == "failed"]
        all_failed = bool(failed) and len(failed) == len(report["items"])
        report.update(
            source_id=self.helper.connector_id,
            work_id=work_id,
            mode=request.mode,
            status="failed" if all_failed else "completed",
            error=failed[0]["error"] if all_failed else None,
            duration_ms=int((time.monotonic() - started) * 1000),
            retention_days=self.retention_days,
            query_language=self.query_language,
            index=self.index,
        )
        self._send(request.run_id, report)
        self.logger.info(
            "[HUNT] Reported",
            {
                "run_id": request.run_id,
                "mode": request.mode,
                "items": len(report["items"]),
                "failed": len(failed),
                "duration_ms": report["duration_ms"],
            },
        )
        return "Hunt failed" if all_failed else "Hunt reported"

    def _prepare(self, rule: HuntRule) -> dict[str, Any]:
        answer: dict[str, Any] = {"rule_id": rule.id, "status": "searched"}
        if rule.language == SIGMA:
            try:
                answer["query"] = self.translate_sigma(rule.content)
            except Exception as err:
                answer.update(status="failed", error=self._explain(err))
        elif rule.language == self.query_language:
            answer["query"] = rule.content
        else:
            answer["status"] = "unsupported"
        return answer

    def _run(self, request: HuntRequest, search: HuntSearch) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        seen: list[tuple[dict[str, Any], HuntFinding]] = []
        fatal: str | None = None  # why nothing more can be searched
        for kind, values in self._batches(request):
            found, fatal = self._run_values(kind, values, search, seen, fatal)
            items += found
        for rule in request.rules:
            item, fatal = self._run_rule(rule, search, fatal)
            items.append(item)
        if not fatal:
            self._add_examples(request, search, seen)
        return items

    def _run_values(
        self,
        kind: str,
        values: list[str],
        search: HuntSearch,
        seen: list[tuple[dict[str, Any], HuntFinding]],
        fatal: str | None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Return the answer for each value, and why nothing more can be searched."""
        if not self.fields_of(kind):
            return [
                {"kind": kind, "value": value, "status": "unsupported"}
                for value in values
            ], fatal
        items: list[dict[str, Any]] = []
        waiting = dict.fromkeys(values)
        error = fatal or "The platform gave no answer for this value."
        if not fatal:
            try:
                search.check()
                for value, finding in self.search_values(kind, values, search):
                    waiting.pop(value, None)
                    item = {"kind": kind, "value": value, **finding.to_input()}
                    items.append(item)
                    if finding.events_count > 0:
                        seen.append((item, finding))
            except HuntCancelledError:
                raise
            except Exception as err:
                error = self._explain(err)
                fatal = error if isinstance(err, FATAL_ERRORS) else None
        # What was read before a failure is kept.
        items += [
            {"kind": kind, "value": value, "status": "failed", "error": error}
            for value in waiting
        ]
        return items, fatal

    def _run_rule(
        self, rule: HuntRule, search: HuntSearch, fatal: str | None
    ) -> tuple[dict[str, Any], str | None]:
        """Return the answer for a rule, and why nothing more can be searched."""
        if rule.language not in (SIGMA, self.query_language):
            return {"rule_id": rule.id, "status": "unsupported"}, fatal
        error = fatal or "No query was approved."
        if rule.query and not fatal:
            try:
                search.check()
                answer = self.search_rule(rule.query, search).to_input()
                return {**answer, "rule_id": rule.id, "query": rule.query}, None
            except HuntCancelledError:
                raise
            except Exception as err:
                error = self._explain(err)
                fatal = error if isinstance(err, FATAL_ERRORS) else None
        return {"rule_id": rule.id, "status": "failed", "error": error}, fatal

    def _batches(self, request: HuntRequest) -> Iterator[tuple[str, list[str]]]:
        by_kind: dict[str, dict[str, None]] = {}
        for value in request.values:
            by_kind.setdefault(value.kind, {})[value.value] = None
        for kind, unique in by_kind.items():
            values = list(unique)
            for offset in range(0, len(values), self.batch_size):
                yield kind, values[offset : offset + self.batch_size]

    def _add_examples(
        self,
        request: HuntRequest,
        search: HuntSearch,
        seen: list[tuple[dict[str, Any], HuntFinding]],
    ) -> None:
        """Add examples to what was seen, within the time of one query for all of them.

        They only illustrate the answer: without them, a value is still seen.
        """
        if not request.limits.examples_per_item:
            return
        seconds = min(request.limits.query_seconds, max(1, int(search.remaining())))
        limits: HuntLimits = request.limits.model_copy(update={"run_seconds": seconds})
        examples = HuntSearch(
            request.period,
            limits,
            search.is_cancelled,
            search.clock,
            search.sleeper,
        )
        for item, finding in seen:
            try:
                examples.check()
                self.find_examples(finding, examples)
            except HuntCancelledError:
                raise
            except Exception as err:
                self._explain(err)
                if isinstance(err, FATAL_ERRORS):
                    break
            item["examples"] = [example.to_input() for example in finding.examples]
        search.queries += examples.queries

    def _explain(self, err: Exception) -> str:
        """Return what analysts are told of a failure, and log its type only."""
        if isinstance(err, HuntError):
            self.logger.warning("[HUNT] Search failed", {"error": type(err).__name__})
            return str(err)
        # The message of an unexpected error may hold a value: where it comes from is enough.
        frame = traceback.extract_tb(err.__traceback__)[-1:]
        where = f"{frame[0].filename}:{frame[0].lineno}" if frame else None
        self.logger.error(
            "[HUNT] Unexpected error", {"error": type(err).__name__, "at": where}
        )
        return UNEXPECTED_ERROR

    def _is_cancelled(self, work_id: str | None) -> bool:
        """Tell whether OpenCTI deleted the work, which it does when a hunt is cancelled."""
        if not work_id:
            return False
        try:
            return not self.helper.api.work.get_is_work_alive(work_id)
        except Exception as err:
            # OpenCTI cannot answer for now: the search goes on.
            self.logger.warning(
                "[HUNT] Cancellation cannot be checked", {"error": type(err).__name__}
            )
            return False

    def _send(self, run_id: str, report: dict[str, Any]) -> None:
        """Send the report. OpenCTI may restart during a long search: try again for a while."""
        for attempt in range(1, REPORT_ATTEMPTS + 1):
            try:
                self.helper.api.query(REPORT_MUTATION, {"id": run_id, "input": report})
                return
            except (requests.RequestException, ValueError) as err:
                # pycti gives the error of OpenCTI as a dictionary, and the body of
                # an answer that does not come from it, e.g. of a proxy, as text.
                refusal = err.args[0] if err.args else None
                if isinstance(refusal, dict):
                    message = str(refusal.get("error_message"))
                    if attempt > 1 and "already received" in message:
                        return
                    # Its details may quote the report.
                    self.logger.error("[HUNT] Report refused", {"error": message})
                    raise RuntimeError("OpenCTI refused the report") from None
                self.logger.warning(
                    "[HUNT] Report not sent",
                    {"error": type(err).__name__, "attempt": attempt},
                )
            if attempt < REPORT_ATTEMPTS:
                time.sleep(REPORT_RETRY_SECONDS * attempt)
        raise RuntimeError("The report could not be sent to OpenCTI")
