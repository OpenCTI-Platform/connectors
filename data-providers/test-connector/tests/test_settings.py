from pathlib import Path

import pytest
from pydantic import ValidationError

from shared.config import load_config
from test_connector.settings import ToolSettings


@pytest.fixture(autouse=True)
def no_tool_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("TEST_CONNECTOR_OUTPUT_DIR", raising=False)
    monkeypatch.delenv("TEST_CONNECTOR_LOG_LEVEL", raising=False)


def test_defaults() -> None:
    settings = load_config(ToolSettings)

    assert settings.output_dir == Path("output")
    assert settings.log_level == "INFO"


def test_values_from_the_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("TEST_CONNECTOR_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setenv("TEST_CONNECTOR_LOG_LEVEL", "DEBUG")

    settings = load_config(ToolSettings)

    assert settings.output_dir == tmp_path
    assert settings.log_level == "DEBUG"


def test_invalid_log_level_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_CONNECTOR_LOG_LEVEL", "VERBOSE")

    with pytest.raises(ValidationError):
        load_config(ToolSettings)
