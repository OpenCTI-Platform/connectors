# pragma: no cover # Do not compute coverage on test files
"""Offer tests for the base class of the hunt connectors."""

import json
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from connectors_sdk import InternalHuntConnector
from connectors_sdk.connectors.internal_hunt import internal_hunt_connector
from connectors_sdk.connectors.internal_hunt.deadline import HuntSearch
from connectors_sdk.connectors.internal_hunt.exceptions import (
    HuntAccessError,
    HuntCancelledError,
    HuntError,
    HuntQueryTimeoutError,
    HuntTimeLimitError,
)
from connectors_sdk.connectors.internal_hunt.models import (
    HuntExample,
    HuntFinding,
    HuntLimits,
    HuntPeriod,
    summarize_event,
)

SEEN = datetime(2026, 12, 20, tzinfo=timezone.utc)


class FakeConnector(InternalHuntConnector):
    """Sees every value that starts with "seen", and fails as the test asks."""

    query_language = "logscale"
    index = "repository"
    batch_size = 2

    def __init__(self, helper: Any) -> None:
        super().__init__(helper, retention_days=7)
        self.fail_on: dict[str, Exception] = {}
        self.batches: list[list[str]] = []
        self.examples_error: Exception | None = None

    def fields_of(self, kind: str) -> list[str]:
        return [] if kind == "url" else [f"{kind}_field"]

    def translate_sigma(self, content: str) -> str:
        if content in self.fail_on:
            raise self.fail_on[content]
        return f"query of {content}"

    def search_values(
        self, kind: str, values: list[str], search: HuntSearch
    ) -> Iterator[tuple[str, HuntFinding]]:
        search.start_query()
        self.batches.append(values)
        for value in values:
            if value in self.fail_on:
                raise self.fail_on[value]
            finding = HuntFinding(query=f"q:{value}")
            if value.startswith("seen"):
                finding.add(3, "HOST", SEEN, SEEN)
            yield value, finding

    def search_rule(self, query: str, search: HuntSearch) -> HuntFinding:
        if query in self.fail_on:
            raise self.fail_on[query]
        return HuntFinding(events_count=1)

    def find_examples(self, finding: HuntFinding, search: HuntSearch) -> None:
        if self.examples_error:
            raise self.examples_error
        finding.examples = [HuntExample(index="i", event_id="e", summary="s")]


@pytest.fixture
def helper() -> MagicMock:
    mock = MagicMock(connector_id="connector", work_id="work")
    mock.api.work.get_is_work_alive.return_value = True
    return mock


@pytest.fixture
def connector(helper: MagicMock, monkeypatch: pytest.MonkeyPatch) -> FakeConnector:
    monkeypatch.setattr(internal_hunt_connector.time, "sleep", lambda _: None)
    return FakeConnector(helper)


def request(values: Any = (), rules: Any = (), mode: str = "run") -> dict[str, Any]:
    return {
        "event_type": "INTERNAL_HUNT",
        "mode": mode,
        "run_id": "run",
        "values": [{"kind": kind, "value": value} for kind, value in values],
        "rules": list(rules),
        "period": {
            "start": "2026-12-17T00:00:00.000Z",
            "end": "2026-12-24T00:00:00.000Z",
            "days": 7,
        },
        "limits": {
            "query_seconds": 600,
            "run_seconds": 3600,
            "events_per_query": 10000,
            "examples_per_item": 3,
        },
    }


def report_of(helper: MagicMock) -> dict[str, Any]:
    helper.api.query.assert_called_once()
    variables = helper.api.query.call_args.args[1]
    assert variables["id"] == "run"
    json.dumps(variables)  # what is sent is JSON
    report: dict[str, Any] = variables["input"]
    return report


def by_value(report: dict[str, Any]) -> dict[str, Any]:
    return {item.get("value") or item["rule_id"]: item for item in report["items"]}


def test_a_run_reports_every_item(connector: FakeConnector, helper: MagicMock) -> None:
    """Seen, not seen, not supported: each item asked gets its answer."""
    connector.process_message(
        request(
            [("ipv4", "seen"), ("ipv4", "other"), ("url", "http://a")],
            [
                {"id": "r1", "language": "sigma", "content": "c", "query": "q1"},
                {"id": "r2", "language": "logscale", "content": "q2", "query": "q2"},
                {"id": "r3", "language": "spl", "content": "q3", "query": "q3"},
            ],
        )
    )
    report = report_of(helper)
    items = by_value(report)
    assert items["seen"]["events_count"] == 3
    assert items["seen"]["hosts"] == ["HOST"]
    assert items["seen"]["first_seen"] == "2026-12-20T00:00:00+00:00"
    assert items["seen"]["examples"][0]["event_id"] == "e"
    assert items["other"]["status"] == "searched"
    assert items["other"]["events_count"] == 0
    assert items["http://a"]["status"] == "unsupported"
    assert items["r1"]["events_count"] == 1
    assert items["r1"]["query"] == "q1"
    assert items["r3"]["status"] == "unsupported"
    assert (report["source_id"], report["work_id"], report["mode"]) == (
        "connector",
        "work",
        "run",
    )
    assert (report["status"], report["error"]) == ("completed", None)
    assert report["retention_days"] == 7
    assert report["fields"] == [{"kind": "ipv4", "fields": ["ipv4_field"]}]


def test_a_preparation_searches_nothing(
    connector: FakeConnector, helper: MagicMock
) -> None:
    """Sigma is translated, a native query is kept, and one bad rule fails alone."""
    connector.fail_on = {"bad": HuntError("not valid")}
    connector.process_message(
        request(
            rules=[
                {"id": "ok", "language": "sigma", "content": "rule"},
                {"id": "bad", "language": "sigma", "content": "bad"},
                {"id": "native", "language": "logscale", "content": "a | b "},
                {"id": "other", "language": "spl", "content": "x"},
            ],
            mode="prepare",
        )
    )
    report = report_of(helper)
    items = by_value(report)
    assert items["ok"]["query"] == "query of rule"
    assert (items["bad"]["status"], items["bad"]["error"]) == ("failed", "not valid")
    assert items["native"]["query"] == "a | b "
    assert items["other"]["status"] == "unsupported"
    assert report["status"] == "completed"
    assert connector.batches == []


def test_a_failed_batch_does_not_stop_the_hunt(
    connector: FakeConnector, helper: MagicMock
) -> None:
    """What was read before the failure is kept, the rest of the batch failed."""
    connector.fail_on = {"b": HuntError("too long")}
    connector.process_message(request([("ipv4", v) for v in ("a", "b", "c")]))
    items = by_value(report_of(helper))
    assert items["a"]["status"] == "searched"
    assert (items["b"]["status"], items["b"]["error"]) == ("failed", "too long")
    assert items["c"]["status"] == "searched"


@pytest.mark.parametrize("error", [HuntAccessError("refused"), HuntTimeLimitError("x")])
def test_nothing_more_is_searched_when_it_cannot_be(
    connector: FakeConnector, helper: MagicMock, error: Exception
) -> None:
    """No access or no time left: every remaining item failed, with the reason."""
    connector.fail_on = {"a": error}
    connector.process_message(
        request(
            [("ipv4", v) for v in ("a", "b", "c")],
            [{"id": "r", "language": "sigma", "content": "c", "query": "q"}],
        )
    )
    report = report_of(helper)
    assert connector.batches == [["a", "b"]]
    assert {item["status"] for item in report["items"]} == {"failed"}
    assert {item["error"] for item in report["items"]} == {str(error)}
    assert (report["status"], report["error"]) == ("failed", str(error))


def test_a_cancelled_hunt_reports_nothing(
    connector: FakeConnector, helper: MagicMock
) -> None:
    """The work was deleted: nothing is searched nor reported."""
    helper.api.work.get_is_work_alive.return_value = False
    assert connector.process_message(request([("ipv4", "a")])) == "Hunt cancelled"
    assert connector.batches == []
    helper.api.query.assert_not_called()


def test_a_hunt_goes_on_when_cancellation_cannot_be_checked(
    connector: FakeConnector, helper: MagicMock
) -> None:
    """OpenCTI may be restarting."""
    helper.api.work.get_is_work_alive.side_effect = ValueError("502")
    connector.process_message(request([("ipv4", "a")]))
    assert by_value(report_of(helper))["a"]["status"] == "searched"


def test_a_value_stays_seen_without_examples(
    connector: FakeConnector, helper: MagicMock
) -> None:
    """Examples only illustrate the answer."""
    connector.examples_error = HuntQueryTimeoutError("slow")
    connector.process_message(request([("ipv4", "seen")]))
    item = by_value(report_of(helper))["seen"]
    assert (item["events_count"], item["examples"]) == (3, [])


def test_values_and_queries_are_never_logged(
    connector: FakeConnector, helper: MagicMock
) -> None:
    """Neither in a log nor in the message of the work, even on unexpected errors."""
    connector.fail_on = {
        "seen-secret": RuntimeError("seen-secret is bad"),
        "secret-query": HuntError("secret-query is bad"),
    }
    message = connector.process_message(
        request(
            [("ipv4", "seen-secret")],
            [{"id": "r", "language": "sigma", "content": "c", "query": "secret-query"}],
        )
    )
    items = by_value(report_of(helper))
    assert items["seen-secret"]["error"] == internal_hunt_connector.UNEXPECTED_ERROR
    assert items["r"]["error"] == "secret-query is bad"
    assert "secret" not in str(helper.connector_logger.mock_calls) + message


class TestSend:
    """The report of a long search must not be lost."""

    def test_sent_again_when_opencti_is_away(
        self, connector: FakeConnector, helper: MagicMock
    ) -> None:
        """A network failure, then the page of a proxy, then OpenCTI is back."""
        helper.api.query.side_effect = [
            requests.ConnectionError(),
            ValueError("<html>502</html>"),
            {},
        ]
        connector.process_message(request([("ipv4", "a")]))
        assert helper.api.query.call_count == 3

    def test_already_received(
        self, connector: FakeConnector, helper: MagicMock
    ) -> None:
        """The first attempt was received although its answer was lost."""
        helper.api.query.side_effect = [
            requests.Timeout(),
            ValueError({"error_message": "This report was already received"}),
        ]
        assert connector.process_message(request([("ipv4", "a")])) == "Hunt reported"

    def test_refused(self, connector: FakeConnector, helper: MagicMock) -> None:
        """A refusal is not sent again, and its details are not repeated."""
        helper.api.query.side_effect = ValueError(
            {"error_message": "no longer waits", "input": "secret"}
        )
        with pytest.raises(RuntimeError, match="refused") as err:
            connector.process_message(request([("ipv4", "a")]))
        assert "secret" not in str(err.value)
        assert "secret" not in str(helper.connector_logger.mock_calls)
        assert helper.api.query.call_count == 1

    def test_opencti_never_comes_back(
        self, connector: FakeConnector, helper: MagicMock
    ) -> None:
        """The connector gives up, and the work is closed in error."""
        helper.api.query.side_effect = requests.ConnectionError()
        with pytest.raises(RuntimeError, match="could not be sent"):
            connector.process_message(request([("ipv4", "a")]))


class TestDeadline:
    """The time of a query and of a hunt."""

    def search(self, cancelled: Any = lambda: False) -> tuple[HuntSearch, list[float]]:
        now = [0.0]
        period = HuntPeriod(start=SEEN, end=SEEN, days=7)
        limits = HuntLimits(query_seconds=10, run_seconds=15)
        search = HuntSearch(
            period,
            limits,
            cancelled,
            lambda: now[0],
            lambda seconds: now.__setitem__(0, now[0] + seconds),
        )
        return search, now

    def test_query_then_hunt(self) -> None:
        """A query has its own limit, cut by what is left to the hunt."""
        search, now = self.search()
        first = search.start_query()
        assert first.remaining() == 10
        first.sleep(60)
        assert now == [10]
        with pytest.raises(HuntQueryTimeoutError):
            first.remaining()
        second = search.start_query()
        assert second.remaining() == 5
        second.sleep(60)
        with pytest.raises(HuntTimeLimitError):
            second.remaining()

    def test_cancelled_during_a_query(self) -> None:
        """OpenCTI is asked from time to time, not at each poll."""
        answers = iter([False, True])
        search, now = self.search(lambda: next(answers))
        deadline = search.start_query()
        deadline.remaining()
        now[0] = 9
        deadline.remaining()
        search._cancel_checked_at = -10
        with pytest.raises(HuntCancelledError):
            deadline.remaining()


def test_finding_merges_hosts_whatever_their_case() -> None:
    """One host is counted once, and what a limit cut is told."""
    finding = HuntFinding(incomplete="cut")
    finding.add(1, "Host", SEEN, SEEN)
    finding.add(2, "HOST")
    finding.add(1, None)
    answer = finding.to_input()
    assert answer["events_count"] == 4
    assert answer["hosts"] == ["Host"]
    assert answer["hosts_count"] == 1
    assert (answer["status"], answer["error"]) == ("limit_reached", "cut")


def test_summarize_event() -> None:
    """Only the fields asked and present."""
    event = {"a": 1, "b": "", "c": "x", "d": "hidden"}
    assert summarize_event(event, ["a", "b", "c", "e"]) == "a: 1 · c: x"


def test_cancelled_while_searching(connector: FakeConnector, helper: MagicMock) -> None:
    """A cancellation seen by a value, a rule or an example stops everything."""
    rule = {"id": "r", "language": "sigma", "content": "c", "query": "q"}
    for fail_on, examples_error in (
        ({"seen": HuntCancelledError()}, None),
        ({"q": HuntCancelledError()}, None),
        ({}, HuntCancelledError()),
    ):
        connector.fail_on = fail_on  # type: ignore[assignment]
        connector.examples_error = examples_error
        answer = connector.process_message(request([("ipv4", "seen")], [rule]))
        assert answer == "Hunt cancelled"
    helper.api.query.assert_not_called()


def test_rules_fail_one_by_one(connector: FakeConnector, helper: MagicMock) -> None:
    """Without time left, the next rules are not run. Without a query, neither."""
    connector.fail_on = {"q2": HuntTimeLimitError("no time")}
    rules = [
        {"id": "r0", "language": "sigma", "content": "c"},
        {"id": "r1", "language": "sigma", "content": "c", "query": "q1"},
        {"id": "r2", "language": "sigma", "content": "c", "query": "q2"},
        {"id": "r3", "language": "sigma", "content": "c", "query": "q3"},
    ]
    connector.process_message(request(rules=rules))
    items = by_value(report_of(helper))
    assert items["r0"]["error"] == "No query was approved."
    assert items["r1"]["status"] == "searched"
    assert items["r2"]["error"] == items["r3"]["error"] == "no time"


def test_examples_stop_with_their_time(
    connector: FakeConnector, helper: MagicMock
) -> None:
    """And none is read when OpenCTI wants none."""
    connector.examples_error = HuntTimeLimitError("no time")
    connector.process_message(request([("ipv4", "seen1"), ("ipv4", "seen2")]))
    assert [i["events_count"] for i in report_of(helper)["items"]] == [3, 3]
    helper.api.query.reset_mock()
    message = request([("ipv4", "seen1")])
    message["limits"]["examples_per_item"] = 0
    connector.process_message(message)
    assert report_of(helper)["items"][0]["examples"] == []


def test_without_work(connector: FakeConnector, helper: MagicMock) -> None:
    """Nothing to check for a cancellation, and starting listens to OpenCTI."""
    assert connector._is_cancelled(None) is False
    connector.start()
    helper.listen.assert_called_once_with(message_callback=connector.process_message)
