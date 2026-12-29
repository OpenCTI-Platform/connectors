import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from provider_runner import SettingsError, extract_id, extract_since, run_provider_from_env
from tests.fakes import FakeProvider

SINCE = datetime(2026, 12, 1, tzinfo=UTC)


@pytest.fixture(autouse=True)
def api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_API_KEY", "key")


def source(built: list[FakeProvider] | None = None, **scripted: Any) -> type[FakeProvider]:
    """A provider class returning two ids unless told otherwise, recording what is built."""

    class Source(FakeProvider):
        @classmethod
        def from_settings(cls, config: Any) -> "Source":
            provider = cls(config, **{"ids": ["a", "b"], **scripted})
            if built is not None:
                built.append(provider)
            return provider

    return Source


def names(folder: Path) -> list[str]:
    return sorted(path.name for path in folder.glob("*.json"))


def test_polls_from_the_date_and_writes_in_the_folder(tmp_path: Path) -> None:
    built: list[FakeProvider] = []

    result = extract_since(source(built), SINCE, tmp_path / "out")

    assert built[0].cursors == [SINCE]
    assert (result.polled, result.written, result.failed) == (2, 2, 0)
    assert len(names(tmp_path / "out")) == 2
    assert all("-bundle--" in name for name in names(tmp_path / "out"))


def test_date_without_time_zone_is_utc(tmp_path: Path) -> None:
    built: list[FakeProvider] = []

    extract_since(source(built), datetime(2026, 12, 1), tmp_path)

    assert built[0].cursors == [SINCE]


def test_limit(tmp_path: Path) -> None:
    built: list[FakeProvider] = []

    result = extract_since(source(built, ids=list("abcde")), SINCE, tmp_path, limit=2)

    assert built[0].extracted == ["a", "b"]
    assert (result.polled, result.written) == (5, 2)


@pytest.mark.parametrize("limit", [0, -1])
def test_limit_below_one_raises_before_building(tmp_path: Path, limit: int) -> None:
    built: list[FakeProvider] = []

    with pytest.raises(ValueError, match="limit"):
        extract_since(source(built), SINCE, tmp_path, limit=limit)

    assert built == []


def test_missing_setting_raises_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("FAKE_API_KEY")

    with pytest.raises(SettingsError, match="FAKE_API_KEY"):
        extract_since(source(), SINCE, tmp_path / "out")

    assert not (tmp_path / "out").exists()


def test_build_error_reaches_the_caller(tmp_path: Path) -> None:
    class Unbuildable(FakeProvider):
        @classmethod
        def from_settings(cls, config: Any) -> "Unbuildable":
            raise PermissionError("cannot create")

    with pytest.raises(PermissionError):
        extract_since(Unbuildable, SINCE, tmp_path / "out")

    assert not (tmp_path / "out").exists()


def test_poll_error_reaches_the_caller(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="poll failed"):
        extract_since(source(fail_poll=True), SINCE, tmp_path / "out")

    assert not (tmp_path / "out").exists()


def test_poll_returning_nothing_writes_nothing(tmp_path: Path) -> None:
    result = extract_since(source(ids=[]), SINCE, tmp_path / "out")

    assert (result.polled, result.failed) == (0, 0)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("stage", ["failing_extract", "failing_transform"])
def test_failing_id_is_counted_and_the_others_written(tmp_path: Path, stage: str) -> None:
    provider = source(ids=["a", "b", "c"], **{stage: frozenset({"b"})})

    result = extract_since(provider, SINCE, tmp_path)

    assert (result.written, result.failed, result.exit_code) == (2, 1, 1)


def test_native_models_are_written_next_to_the_bundles(tmp_path: Path) -> None:
    extract_since(source(), SINCE, tmp_path, save_native=True)

    natives = [name for name in names(tmp_path) if "-bundle--" not in name]
    assert len(names(tmp_path)) == 4
    assert [name.split("-", 1)[1] for name in natives] == ["a.json", "b.json"]


def test_native_file_stays_when_the_transform_fails(tmp_path: Path) -> None:
    extract_id(source(failing_transform=frozenset({"a"})), "a", tmp_path, save_native=True)

    assert [name.split("-", 1)[1] for name in names(tmp_path)] == ["a.json"]


def test_by_id_does_not_poll(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger="provider_runner")

    result = extract_id(source(fail_poll=True), "b", tmp_path)

    assert (result.polled, result.written) == (None, 1)
    assert len(names(tmp_path)) == 1
    assert "Poll skipped" in caplog.text


def test_unknown_id_is_counted_and_writes_nothing(tmp_path: Path) -> None:
    result = extract_id(source(failing_extract=frozenset({"x"})), "x", tmp_path / "out")

    assert (result.written, result.failed) == (0, 1)
    assert not (tmp_path / "out").exists()


def test_running_twice_writes_new_files(tmp_path: Path) -> None:
    extract_since(source(), SINCE, tmp_path)
    extract_since(source(), SINCE, tmp_path)

    assert len(names(tmp_path)) == 4


def test_logging_configuration_of_the_caller_is_left_alone(tmp_path: Path) -> None:
    logger = logging.getLogger("provider_runner")

    extract_since(source(), SINCE, tmp_path)

    assert (logger.level, logger.handlers) == (logging.NOTSET, [])


# --- run from the runner settings


def test_defaults_poll_the_last_hour_and_write_bundles_under_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    built: list[FakeProvider] = []
    before = datetime.now(UTC)

    result = run_provider_from_env(source(built, ids=list("abc")))

    [cursor] = built[0].cursors
    assert cursor is not None
    assert before - timedelta(hours=1) <= cursor <= datetime.now(UTC) - timedelta(hours=1)
    assert result.written == 3
    assert len(names(tmp_path / "output")) == 3


def test_runner_settings_are_applied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROVIDER_RUNNER_OUTPUT_PATH", str(tmp_path / "out"))
    monkeypatch.setenv("PROVIDER_RUNNER_LIMIT", "2")
    monkeypatch.setenv("PROVIDER_RUNNER_LOOKBACK", "PT6H")
    monkeypatch.setenv("PROVIDER_RUNNER_SAVE_NATIVE", "true")
    built: list[FakeProvider] = []
    before = datetime.now(UTC)

    run_provider_from_env(source(built, ids=list("abc")))

    [cursor] = built[0].cursors
    assert cursor is not None
    assert before - timedelta(hours=6) <= cursor <= datetime.now(UTC) - timedelta(hours=6)
    assert built[0].extracted == ["a", "b"]
    assert len(names(tmp_path / "out")) == 4


def test_empty_runner_variable_means_unset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PROVIDER_RUNNER_LIMIT", "")

    assert run_provider_from_env(source()).written == 2


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("PROVIDER_RUNNER_LIMIT", "0"),
        ("PROVIDER_RUNNER_LOOKBACK", "PT0S"),
        ("PROVIDER_RUNNER_LOOKBACK", "yesterday"),
        ("PROVIDER_RUNNER_SAVE_NATIVE", "maybe"),
    ],
)
def test_invalid_runner_setting_is_named_and_the_provider_not_built(
    monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.setenv(variable, value)
    built: list[FakeProvider] = []

    with pytest.raises(SettingsError, match=f"Invalid runner settings, {variable}"):
        run_provider_from_env(source(built))

    assert built == []
