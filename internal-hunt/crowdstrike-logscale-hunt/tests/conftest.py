"""Pytest fixtures shared by all the tests."""

import os
import sys
from typing import Any

import pytest

# Let test files import "connector" the same way `main.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402


def settings_of(platform: dict[str, Any], **connector: Any) -> ConnectorSettings:
    """Settings for the tests: no environment variable or `config.yml` is read."""

    class TestConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id", **connector},
                    "crowdstrike_logscale_hunt": platform,
                }
            )

    return TestConnectorSettings()


FALCON = {
    "base_url": "https://api.us-2.crowdstrike.com",
    "client_id": "client",
    "client_secret": "secret",
    "retention_days": 7,
}
LOGSCALE = {
    "deployment": "logscale",
    "base_url": "https://logscale.example",
    "api_token": "token",
    "repository": "my repo",
    "retention_days": 30,
}


@pytest.fixture
def falcon() -> ConnectorSettings:
    return settings_of(FALCON)


@pytest.fixture
def logscale() -> ConnectorSettings:
    return settings_of(LOGSCALE)
