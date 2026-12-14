"""Shared pytest fixtures for the whole test suite."""

import os
import sys
from typing import Any

import pytest

# Let test files import "connector"/"rst_threat_library_client" like `main.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402


class FakeLogger:
    """Minimal stand-in for the SDK logger."""

    def info(self, *args: Any, **kwargs: Any) -> None:
        pass

    def debug(self, *args: Any, **kwargs: Any) -> None:
        pass

    def warning(self, *args: Any, **kwargs: Any) -> None:
        pass

    def error(self, *args: Any, **kwargs: Any) -> None:
        pass

    def exception(self, *args: Any, **kwargs: Any) -> None:
        pass


@pytest.fixture
def fake_logger() -> FakeLogger:
    """A fresh `FakeLogger` for each test."""
    return FakeLogger()


class TestConnectorSettings(ConnectorSettings):
    """Fake but valid `ConnectorSettings` for tests."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "intrusion-set,malware,tool,campaign",
                    "log_level": "error",
                    "duration_period": "PT5M",
                    "tlp_level": "amber",
                },
                "rst_threat_library": {
                    "api_key": "test-api-key",
                    "import_since": "2026-01-01T00:00:00Z",
                },
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    """A fresh `TestConnectorSettings` for each test."""
    return TestConnectorSettings()
