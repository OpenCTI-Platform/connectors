import logging
from pathlib import Path

import pytest

from shared.config import load_config
from cli_test_connector.loading import (
    EnvFileMissingError,
    SettingsError,
    build_provider,
    load_env_file,
)
from cli_test_connector.settings import ToolSettings
from tests.fakes import FakeProvider


def api_key_of(provider: object) -> str:
    assert isinstance(provider, FakeProvider)
    assert provider.settings is not None
    return provider.settings.api_key.get_secret_value()


def test_value_from_the_env_file_of_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("FAKE_API_KEY=from-cwd\n")

    loaded = load_env_file(None)
    provider = build_provider(FakeProvider)

    assert loaded == Path.cwd() / ".env"
    assert api_key_of(provider) == "from-cwd"


def test_explicit_file_is_used_instead_of_the_current_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("FAKE_API_KEY=from-cwd\n")
    given = tmp_path / "given.env"
    given.write_text("FAKE_API_KEY=from-file\n")

    assert load_env_file(given) == given
    assert api_key_of(build_provider(FakeProvider)) == "from-file"


def test_missing_explicit_file_raises_and_names_it(tmp_path: Path) -> None:
    missing = tmp_path / "nope.env"

    with pytest.raises(EnvFileMissingError, match="nope.env"):
        load_env_file(missing)


def test_no_env_file_reads_the_environment_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FAKE_API_KEY", "from-environment")
    caplog.set_level(logging.INFO)

    assert load_env_file(None) is None
    assert api_key_of(build_provider(FakeProvider)) == "from-environment"
    assert "No .env file in the current directory" in caplog.text


def test_environment_wins_over_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FAKE_API_KEY", "from-environment")
    given = tmp_path / "given.env"
    given.write_text("FAKE_API_KEY=from-file\n")

    load_env_file(given)

    assert api_key_of(build_provider(FakeProvider)) == "from-environment"


def test_tool_parameters_come_from_the_same_file_without_changing_the_provider(
    tmp_path: Path,
) -> None:
    given = tmp_path / "given.env"
    given.write_text(
        "FAKE_API_KEY=key\n"
        "CLI_TEST_CONNECTOR_OUTPUT_DIR=/some/output\n"
        "CLI_TEST_CONNECTOR_LOG_LEVEL=DEBUG\n"
    )

    load_env_file(given)
    provider = build_provider(FakeProvider)
    tool = load_config(ToolSettings)

    assert tool.output_dir == Path("/some/output")
    assert tool.log_level == "DEBUG"
    assert api_key_of(provider) == "key"
    assert isinstance(provider, FakeProvider)
    assert provider.settings is not None and provider.settings.label == "default"


def test_missing_variable_is_named_and_stops_before_the_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    with pytest.raises(SettingsError) as error:
        build_provider(FakeProvider)

    assert "FAKE_API_KEY" in str(error.value)
    assert "Field required" in str(error.value)
    assert error.value.__cause__ is None


def test_secret_value_never_appears_in_the_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    given = tmp_path / "given.env"
    given.write_text("FAKE_API_KEY=super-secret-value\n")
    caplog.set_level(logging.DEBUG)

    load_env_file(given)
    build_provider(FakeProvider)

    assert "Loaded the environment file" in caplog.text
    assert "super-secret-value" not in caplog.text
