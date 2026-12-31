import logging
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import pytest
from pydantic import BaseModel
from stix2 import Bundle

from cli_test_connector.output import BundleWriter
from cli_test_connector.run import run
from tests.fakes import FakeProvider

SINCE = datetime(2026, 12, 1, tzinfo=UTC)
NOW = datetime(2026, 12, 11, 10, 15, 30, tzinfo=UTC)


def names(bundles: list[Bundle]) -> list[str]:
    return [bundle.objects[0]["name"] for bundle in bundles]


def collect() -> tuple[list[Bundle], Callable[[Bundle, datetime], None]]:
    bundles: list[Bundle] = []

    def sink(bundle: Bundle, started: datetime) -> None:
        bundles.append(bundle)

    return bundles, sink


def test_every_id_is_extracted_transformed_and_handed_over_in_order() -> None:
    bundles, sink = collect()
    provider = FakeProvider(ids=["a", "b", "c"])

    result = run(provider, SINCE, sink)

    assert names(bundles) == ["Fake a", "Fake b", "Fake c"]
    assert (result.polled, result.written, result.failed, result.exit_code) == (3, 3, 0, 0)
    assert provider.cursors == [SINCE]


def test_failing_extract_is_logged_with_its_id_and_the_run_goes_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bundles, sink = collect()
    provider = FakeProvider(ids=["a", "b", "c"], failing_extract=frozenset({"b"}))

    result = run(provider, SINCE, sink)

    assert names(bundles) == ["Fake a", "Fake c"]
    assert (result.written, result.failed, result.exit_code) == (2, 1, 1)
    assert "Element b failed" in caplog.text


def test_failing_transform_is_handled_as_a_failed_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    bundles, sink = collect()
    provider = FakeProvider(ids=["a", "b", "c"], failing_transform=frozenset({"b"}))

    result = run(provider, SINCE, sink)

    assert names(bundles) == ["Fake a", "Fake c"]
    assert (result.written, result.failed) == (2, 1)
    assert "Element b failed" in caplog.text


def test_limit_stops_after_that_many_ids() -> None:
    bundles, sink = collect()
    provider = FakeProvider(ids=["a", "b", "c", "d", "e"])

    result = run(provider, SINCE, sink, limit=2)

    assert provider.extracted == ["a", "b"]
    assert names(bundles) == ["Fake a", "Fake b"]
    assert (result.polled, result.written, result.exit_code) == (5, 2, 0)


def test_empty_poll_hands_over_nothing() -> None:
    bundles, sink = collect()

    result = run(FakeProvider(ids=[]), SINCE, sink)

    assert bundles == []
    assert (result.polled, result.written, result.failed, result.exit_code) == (0, 0, 0, 0)


def test_failing_poll_raises_and_hands_over_nothing() -> None:
    bundles, sink = collect()

    with pytest.raises(RuntimeError, match="poll failed"):
        run(FakeProvider(ids=["a"], fail_poll=True), SINCE, sink)

    assert bundles == []


def logged(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [record.getMessage() for record in caplog.records if record.name.startswith("cli_test_connector")]


def test_two_id_run_logs_each_step_in_order(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="cli_test_connector")
    writer = BundleWriter(tmp_path, "fake")

    run(FakeProvider(ids=["a", "b"]), SINCE, writer.write, clock=lambda: NOW)

    messages = logged(caplog)
    assert [message.split()[0] for message in messages] == [
        "Poll", "Extract", "Transform", "Wrote", "Extract", "Transform", "Wrote", "Done:",
    ]
    assert messages[0] == "Poll from 2026-12-01T00:00:00+00:00: 2 ids, next cursor 2026-01-01 00:00:00"
    assert messages[1] == "Extract 1/2 a"
    assert messages[5] == "Transform b"
    assert messages[-1] == "Done: 2 ids polled, 2 written, 0 failed"


def test_info_level_has_no_detail(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    run(FakeProvider(ids=["a"]), SINCE, collect()[1])

    assert all(record.levelno >= logging.INFO for record in caplog.records)
    assert not any("transformed into" in message for message in logged(caplog))


def test_debug_level_adds_the_detail(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="cli_test_connector")

    run(FakeProvider(ids=["a"]), SINCE, collect()[1])

    messages = logged(caplog)
    assert "Ids polled: ['a']" in messages
    assert "a transformed into 1 objects" in messages


def errors(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]


def test_failing_id_is_one_error_line_with_no_traceback(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    run(FakeProvider(ids=["a", "b"], failing_extract=frozenset({"b"})), SINCE, collect()[1])

    assert errors(caplog) == ["Element b failed, skipped: RuntimeError: extract failed for b"]
    assert "Traceback" not in caplog.text


def test_failing_id_traceback_appears_at_debug(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger="cli_test_connector")

    run(FakeProvider(ids=["b"], failing_extract=frozenset({"b"})), SINCE, collect()[1])

    assert len(errors(caplog)) == 1
    assert "Traceback" in caplog.text


def ticking(*times: datetime) -> Callable[[], datetime]:
    remaining = iter(times)
    return lambda: next(remaining)


def test_each_id_gets_the_time_at_which_its_extract_started() -> None:
    first = datetime(2026, 12, 11, 10, 0, 1, tzinfo=UTC)
    second = datetime(2026, 12, 11, 10, 0, 7, tzinfo=UTC)
    started: list[datetime] = []

    def sink(bundle: Bundle, at: datetime) -> None:
        started.append(at)

    run(FakeProvider(ids=["a", "b"]), SINCE, sink, clock=ticking(first, second))

    assert started == [first, second]


def test_bundle_file_name_carries_the_time_of_the_extract_not_of_the_write(tmp_path: Path) -> None:
    first = datetime(2026, 12, 11, 10, 0, 1, tzinfo=UTC)
    second = datetime(2026, 12, 11, 10, 0, 7, tzinfo=UTC)
    writer = BundleWriter(tmp_path, "fake")

    run(FakeProvider(ids=["a", "b"]), SINCE, writer.write, clock=ticking(first, second))

    stamps = sorted(path.name.split("-bundle--")[0] for path in (tmp_path / "fake").glob("*.json"))
    assert stamps == ["20261211T100001Z", "20261211T100007Z"]


def collect_native() -> tuple[list[tuple[str, str, datetime]], Callable[[str, BaseModel, datetime], None]]:
    saved: list[tuple[str, str, datetime]] = []

    def native_sink(id: str, native: BaseModel, started: datetime) -> None:
        saved.append((id, type(native).__name__, started))

    return saved, native_sink


def test_without_a_native_sink_nothing_is_saved() -> None:
    bundles, sink = collect()

    run(FakeProvider(ids=["a", "b"]), SINCE, sink)

    assert len(bundles) == 2


def test_native_model_is_saved_for_each_id_with_the_time_of_its_bundle() -> None:
    first = datetime(2026, 12, 11, 10, 0, 1, tzinfo=UTC)
    second = datetime(2026, 12, 11, 10, 0, 7, tzinfo=UTC)
    saved, native_sink = collect_native()
    started: list[datetime] = []

    def sink(bundle: Bundle, at: datetime) -> None:
        started.append(at)

    run(
        FakeProvider(ids=["a", "b"]),
        SINCE,
        sink,
        clock=ticking(first, second),
        native_sink=native_sink,
    )

    assert saved == [("a", "FakeNative", first), ("b", "FakeNative", second)]
    assert started == [first, second]


def test_native_model_is_kept_when_the_transform_fails() -> None:
    saved, native_sink = collect_native()
    bundles, sink = collect()

    result = run(
        FakeProvider(ids=["a", "b"], failing_transform=frozenset({"b"})),
        SINCE,
        sink,
        native_sink=native_sink,
    )

    assert [entry[0] for entry in saved] == ["a", "b"]
    assert len(bundles) == 1
    assert (result.written, result.failed) == (1, 1)


def test_no_native_model_is_saved_when_the_extract_fails() -> None:
    saved, native_sink = collect_native()

    run(
        FakeProvider(ids=["a", "b"], failing_extract=frozenset({"b"})),
        SINCE,
        collect()[1],
        native_sink=native_sink,
    )

    assert [entry[0] for entry in saved] == ["a"]


# --- run on given ids


def test_run_on_an_id_does_not_poll_and_processes_only_that_id() -> None:
    bundles, sink = collect()
    provider = FakeProvider(ids=["a", "b"])

    result = run(provider, None, sink, ids=["b"])

    assert provider.cursors == []
    assert provider.extracted == ["b"]
    assert names(bundles) == ["Fake b"]
    assert (result.polled, result.written, result.failed, result.exit_code) == (None, 1, 0, 0)


def test_run_on_an_id_saves_the_native_model_when_asked() -> None:
    _, sink = collect()
    saved, native_sink = collect_native()

    run(FakeProvider(), None, sink, clock=lambda: NOW, native_sink=native_sink, ids=["a"])

    assert saved == [("a", "FakeNative", NOW)]


def test_unknown_id_is_a_failed_element(caplog: pytest.LogCaptureFixture) -> None:
    bundles, sink = collect()

    result = run(FakeProvider(failing_extract=frozenset({"x"})), None, sink, ids=["x"])

    assert bundles == []
    assert (result.written, result.failed, result.exit_code) == (0, 1, 1)
    assert "Element x failed" in caplog.text


def test_run_on_an_id_says_the_poll_is_skipped_and_reports_no_polled_count(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    run(FakeProvider(), None, collect()[1], ids=["a"])

    messages = logged(caplog)
    assert messages[0] == "Poll skipped, id given: a"
    assert messages[-1] == "Done: 1 written, 0 failed"


def test_run_without_ids_nor_date_is_refused() -> None:
    with pytest.raises(ValueError, match="start date"):
        run(FakeProvider(), None, collect()[1])
