import logging
from importlib.metadata import EntryPoint
from pathlib import Path
from typing import Any

import pytest

from cli_test_connector import cli
from cli_test_connector.cli import build_parser, main
from tests.fakes import FakeProvider

FAKE = EntryPoint(name="fake-provider", value="tests.fakes:FakeProvider", group="stix_data_providers")
OTHER = EntryPoint(name="another-provider", value="tests.fakes:FakeProvider", group="stix_data_providers")


def source_provider(failing: frozenset[str] = frozenset(), fail_poll: bool = False) -> type[FakeProvider]:
    """A provider class that returns two ids, as a source would, built by the CLI."""

    class Source(FakeProvider):
        @classmethod
        def from_settings(cls, config: Any) -> "Source":
            return cls(config, ids=["a", "b"], failing_extract=failing, fail_poll=fail_poll)

    return Source


@pytest.fixture
def installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "installed_entry_points", lambda: [FAKE, OTHER])


def run_source(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    provider: type[FakeProvider],
) -> int:
    out = tmp_path / "out"
    (tmp_path / ".env").write_text(f"FAKE_API_KEY=key\nCLI_TEST_CONNECTOR_OUTPUT_DIR={out}\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "installed_entry_points", lambda: [FAKE])
    monkeypatch.setattr(cli, "find_provider_class", lambda name, found: provider)
    return main(["fake-provider", "--since", "2026-12-01T00:00:00Z"])


def test_parser_takes_the_provider_and_its_options() -> None:
    args = build_parser().parse_args(
        ["crowdstrike-actor", "--since", "2026-12-01", "--limit", "2", "--env-file", "x.env"]
    )

    assert (args.provider, args.since, args.limit, args.env_file, args.list) == (
        "crowdstrike-actor",
        "2026-12-01",
        2,
        Path("x.env"),
        False,
    )


@pytest.mark.parametrize("value", ["0", "-3", "two"])
def test_limit_must_be_a_positive_whole_number(value: str) -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["fake-provider", "--since", "2026-12-01", "--limit", value])


def test_list_prints_the_installed_names(
    installed: None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--list"]) == 0

    assert capsys.readouterr().out == "another-provider\nfake-provider\n"


def test_list_says_when_none_is_installed(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(cli, "installed_entry_points", lambda: [])

    assert main(["--list"]) == 0
    assert "No provider is installed" in capsys.readouterr().out


def test_unknown_provider_stops_before_any_settings_are_read(
    installed: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("FAKE_API_KEY=key\n")
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    assert main(["missing", "--since", "2026-12-01"]) == 2

    assert "No provider named 'missing'" in caplog.text
    assert "installed: another-provider, fake-provider" in caplog.text
    assert "environment file" not in caplog.text


def test_invalid_date_is_reported_with_exit_code_2(
    installed: None, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    assert main(["fake-provider", "--since", "yesterday"]) == 2

    assert "Invalid start date 'yesterday'" in caplog.text


def test_missing_since_is_a_usage_error(installed: None) -> None:
    with pytest.raises(SystemExit) as error:
        main(["fake-provider"])

    assert error.value.code == 2


def test_missing_settings_exit_with_2_and_name_the_variable(
    installed: None,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.chdir(tmp_path)
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    assert main(["fake-provider", "--since", "2026-12-01"]) == 2

    assert "FAKE_API_KEY: Field required" in caplog.text


def test_run_writes_one_file_per_bundle_and_exits_0(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code = run_source(monkeypatch, tmp_path, source_provider())

    assert code == 0
    assert len(list((tmp_path / "out" / "fake-provider").glob("*.json"))) == 2


def test_failing_element_exits_1_and_the_others_are_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code = run_source(monkeypatch, tmp_path, source_provider(failing=frozenset({"b"})))

    assert code == 1
    assert len(list((tmp_path / "out" / "fake-provider").glob("*.json"))) == 1


def test_failing_poll_exits_1_and_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code = run_source(monkeypatch, tmp_path, source_provider(fail_poll=True))

    assert code == 1
    assert not (tmp_path / "out").exists()


class Unbuildable(FakeProvider):
    """Building it fails for a reason other than a setting, as a folder it cannot create."""

    @classmethod
    def from_settings(cls, config: Any) -> "Unbuildable":
        raise PermissionError("cannot create /opt/cvelistV5")


def run_with(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, provider: type[FakeProvider]
) -> int:
    (tmp_path / ".env").write_text("FAKE_API_KEY=key\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "installed_entry_points", lambda: [FAKE])
    monkeypatch.setattr(cli, "find_provider_class", lambda name, found: provider)
    return main(["fake-provider", "--since", "2026-12-01"])


def error_messages(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]


def test_provider_that_cannot_be_built_stops_with_one_line_and_no_poll(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    code = run_with(monkeypatch, tmp_path, Unbuildable)

    assert code == 2
    assert error_messages(caplog) == [
        "Could not build the provider: PermissionError: cannot create /opt/cvelistV5"
    ]
    assert "Traceback" not in caplog.text
    assert "Poll from" not in caplog.text


def test_build_traceback_appears_at_debug(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("CLI_TEST_CONNECTOR_LOG_LEVEL", "DEBUG")

    code = run_with(monkeypatch, tmp_path, Unbuildable)

    assert code == 2
    assert len(error_messages(caplog)) == 1
    assert "Traceback" in caplog.text


def test_poll_failure_is_one_line_and_exits_1(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="cli_test_connector")

    code = run_with(monkeypatch, tmp_path, source_provider(fail_poll=True))

    assert code == 1
    assert error_messages(caplog) == [
        "The poll failed, no file written: RuntimeError: poll failed"
    ]
    assert "Traceback" not in caplog.text


def test_native_models_are_not_saved_by_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert build_parser().parse_args(["fake-provider", "--since", "2026-12-01"]).save_native is False

    code = run_source(monkeypatch, tmp_path, source_provider())

    assert code == 0
    names = [path.name for path in (tmp_path / "out" / "fake-provider").glob("*.json")]
    assert len(names) == 2
    assert all("-bundle--" in name for name in names)


def test_save_native_writes_a_native_file_next_to_each_bundle_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    out = tmp_path / "out"
    (tmp_path / ".env").write_text(f"FAKE_API_KEY=key\nCLI_TEST_CONNECTOR_OUTPUT_DIR={out}\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "installed_entry_points", lambda: [FAKE])
    monkeypatch.setattr(cli, "find_provider_class", lambda name, found: source_provider())

    code = main(["fake-provider", "--since", "2026-12-01T00:00:00Z", "--save-native"])

    names = sorted(path.name for path in (out / "fake-provider").glob("*.json"))
    assert code == 0
    assert len(names) == 4
    assert sorted(name for name in names if "-bundle--" not in name)[0].endswith("-a.json")
    assert {name.split("-")[0] for name in names if "-bundle--" in name} == {
        name.split("-")[0] for name in names if "-bundle--" not in name
    }


# --- run by id


def run_by_id(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, provider: type[FakeProvider], id: str
) -> int:
    out = tmp_path / "out"
    (tmp_path / ".env").write_text(f"FAKE_API_KEY=key\nCLI_TEST_CONNECTOR_OUTPUT_DIR={out}\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "installed_entry_points", lambda: [FAKE])
    monkeypatch.setattr(cli, "find_provider_class", lambda name, found: provider)
    return main(["fake-provider", "--id", id])


def test_id_alone_is_accepted_without_a_date() -> None:
    args = build_parser().parse_args(["fake-provider", "--id", "a"])
    assert (args.id, args.since) == ("a", None)


def test_run_by_id_writes_one_file_without_polling(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code = run_by_id(monkeypatch, tmp_path, source_provider(fail_poll=True), "b")

    assert code == 0
    assert len(list((tmp_path / "out" / "fake-provider").glob("*.json"))) == 1


def test_unknown_id_exits_1_and_writes_nothing(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    code = run_by_id(monkeypatch, tmp_path, source_provider(failing=frozenset({"x"})), "x")

    assert code == 1
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "extra, named",
    [(["--since", "2026-12-01"], "--since"), (["--limit", "2"], "--limit")],
    ids=["since", "limit"],
)
def test_id_with_date_or_limit_is_a_usage_error_before_any_settings(
    installed: None,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    extra: list[str],
    named: str,
) -> None:
    monkeypatch.chdir(tmp_path)  # no .env here: settings are not read

    with pytest.raises(SystemExit) as error:
        main(["fake-provider", "--id", "a", *extra])

    assert error.value.code == 2
    message = capsys.readouterr().err
    assert "--id" in message and named in message and "cannot be combined" in message


def test_neither_date_nor_id_says_that_one_is_required(
    installed: None, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as error:
        main(["fake-provider"])

    assert error.value.code == 2
    assert "--since or --id is required" in capsys.readouterr().err
