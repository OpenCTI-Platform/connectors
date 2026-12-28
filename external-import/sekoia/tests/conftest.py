"""Shared pytest fixtures for the whole test suite."""

import os
import sys
from typing import Any

import pytest

# Add the connector root (parent of tests/) to the path so that `src.*` imports resolve.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src import ConnectorSettings  # noqa: E402


class StubConnectorSettings(ConnectorSettings):
    """`ConnectorSettings` with a fixed and valid config dict, for tests.

    It does not read env vars or `config.yml`.
    """

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "test-connector-id",
                    "name": "Test Sekoia",
                    "scope": "indicator,report",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "sekoia": {
                    "api_key": "test-api-key",
                    "base_url": "https://sekoia.test",
                    "collection": "test-collection",
                    "start_date": "2022-01-01",
                    "limit": 100,
                    "create_observables": False,
                    "import_source_list": True,
                    "import_ioc_relationships": False,
                    "confidence_score": 50,
                    "send_confidence": False,
                    "max_external_references": 50,
                },
            }
        )


@pytest.fixture
def connector_settings() -> StubConnectorSettings:
    """A fresh `StubConnectorSettings` for each test."""
    return StubConnectorSettings()
