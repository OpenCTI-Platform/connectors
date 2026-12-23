"""Shared pytest fixtures."""

import os
import sys
from typing import Any

import pytest

# Let tests import "connector"/"hc_intellab_client" the same way `main.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402

API_URL = "https://kong.example.test/v1/data-api/api_123"

VALID_SETTINGS = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "connector-id",
        "name": "HC IntelLab",
        "scope": "Threat-Actor,Malware",
        "log_level": "error",
        "duration_period": "PT1H",
    },
    "hc_intellab": {
        "api_url": API_URL,
        "export_key": "test-export-key",
    },
}


class FakeLogger:
    """Stand-in for the SDK logger that records nothing."""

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
    return FakeLogger()


def settings_from(config: dict[str, Any]) -> ConnectorSettings:
    """`ConnectorSettings` built from a dict instead of env vars/`config.yml`."""

    class _Settings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(config)

    return _Settings()


@pytest.fixture
def connector_settings() -> ConnectorSettings:
    return settings_from(VALID_SETTINGS)
