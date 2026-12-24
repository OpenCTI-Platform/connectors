from pathlib import Path

import pytest
from pydantic import ValidationError

from shared.config import load_config
from cli_test_connector.settings import ToolSettings


def test_defaults() -> None:
    settings = load_config(ToolSettings)

    assert settings.log_level == "INFO"


def test_default_output_is_the_output_folder_of_the_tool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)

    output = load_config(ToolSettings).output_dir

    assert output.is_absolute()
    assert output.parts[-2:] == ("cli-test-connector", "output")


def test_default_output_is_the_same_from_any_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()

    monkeypatch.chdir(first)
    from_first = load_config(ToolSettings).output_dir
    monkeypatch.chdir(second)
    from_second = load_config(ToolSettings).output_dir

    assert from_first == from_second


def test_values_from_the_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CLI_TEST_CONNECTOR_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setenv("CLI_TEST_CONNECTOR_LOG_LEVEL", "DEBUG")

    settings = load_config(ToolSettings)

    assert settings.output_dir == tmp_path
    assert settings.log_level == "DEBUG"


def test_invalid_log_level_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLI_TEST_CONNECTOR_LOG_LEVEL", "VERBOSE")

    with pytest.raises(ValidationError):
        load_config(ToolSettings)
