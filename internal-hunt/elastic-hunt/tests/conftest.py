"""Pytest fixtures shared by all the tests."""

import os
import sys
from typing import Any

import pytest

# Let test files import "connector" the same way `main.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402


class TestConnectorSettings(ConnectorSettings):
    """Valid `ConnectorSettings` for the tests: no environment variable or `config.yml` is read."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"id": "connector-id", "name": "Elastic SOC"},
                "elastic_hunt": {
                    "url": "http://elastic:9200",
                    "index": "logs-*",
                    "retention_days": 14,
                    "kibana_url": "http://kibana:5601",
                },
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    return TestConnectorSettings()
