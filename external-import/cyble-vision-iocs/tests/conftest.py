"""Shared pytest fixtures for the whole test suite."""

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

# Let test files import "connector"/"cyble_client" the same way `main.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"

# Pass as an override value to remove that key from the base settings.
REMOVE = object()

BASE_SETTINGS: dict[str, Any] = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "log_level": "error",
        "duration_period": "PT5M",
    },
    "cyble_vision_iocs": {"api_token": "test-api-token"},
}


def make_settings(overrides: dict[str, Any] | None = None) -> ConnectorSettings:
    """`ConnectorSettings` built from a dict, ignoring the environment and config.yml."""
    data = json.loads(json.dumps(BASE_SETTINGS))
    for section, values in (overrides or {}).items():
        target = data.setdefault(section, {})
        for key, value in values.items():
            if value is REMOVE:
                target.pop(key, None)
            else:
                target[key] = value

    class TestConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(data)

    return TestConnectorSettings()


def load_fixture(name: str) -> dict[str, Any]:
    """Read a JSON API response from tests/fixtures."""
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def connector_settings() -> ConnectorSettings:
    """Valid settings with defaults."""
    return make_settings()
