"""Shared pytest fixtures for the 0DIN connector test suite."""

import os
import sys
from typing import Any

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402


class FakeLogger:
    """Minimal stand-in for the SDK logger."""

    def __init__(self) -> None:
        self.records: list[tuple[str, str, dict[str, Any]]] = []

    def info(self, message: str, *args: Any, **kwargs: Any) -> None:
        self.records.append(("info", message, kwargs.get("meta", {})))

    def debug(self, message: str, *args: Any, **kwargs: Any) -> None:
        self.records.append(("debug", message, kwargs.get("meta", {})))

    def warning(self, message: str, *args: Any, **kwargs: Any) -> None:
        self.records.append(("warning", message, kwargs.get("meta", {})))

    def error(self, message: str, *args: Any, **kwargs: Any) -> None:
        self.records.append(("error", message, kwargs.get("meta", {})))

    def exception(self, message: str, *args: Any, **kwargs: Any) -> None:
        self.records.append(("exception", message, kwargs.get("meta", {})))


@pytest.fixture
def fake_logger() -> FakeLogger:
    """A fresh FakeLogger for each test."""
    return FakeLogger()


class TestConnectorSettings(ConnectorSettings):
    """Fake but valid ConnectorSettings with an API key."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test 0DIN",
                    "scope": "Report,Vulnerability",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "odin": {
                    "api_key": "test-api-key",
                    "tlp_level": "clear",
                    "import_since": "P30D",
                },
            }
        )


class TestConnectorSettingsNoKey(ConnectorSettings):
    """Fake but valid ConnectorSettings without an API key."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test 0DIN",
                    "scope": "Report,Vulnerability",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "odin": {
                    "tlp_level": "clear",
                },
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    """A fresh TestConnectorSettings for each test."""
    return TestConnectorSettings()


@pytest.fixture
def connector_settings_no_key() -> TestConnectorSettingsNoKey:
    """Settings without an API key."""
    return TestConnectorSettingsNoKey()
