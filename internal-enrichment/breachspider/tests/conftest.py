"""Pytest fixtures shared by all the tests.

All the test files in `tests/` can use these fixtures without importing them.
"""

import os
import sys
from typing import Any

import pytest

# Let test files import "connector"/"breachspider_client" the same way `main.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import Software  # noqa: E402


class TestConnectorSettings(ConnectorSettings):
    """Valid `ConnectorSettings` for the tests.

    They do not read environment variables or `config.yml`: `_load_config_dict`
    returns fixed values.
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
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "Software",
                    "log_level": "error",
                },
                "breachspider": {
                    "api_key": "test-api-key",
                },
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    """A fresh `TestConnectorSettings` for each test."""
    return TestConnectorSettings()


def _message(software: Software) -> EnrichmentMessage:
    stix_entity = software.to_stix2_object()
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-internal-id",
                "entity_type": "Software",
                "objectMarking": [],
            },
            "stix_entity": dict(stix_entity),
            "stix_objects": [dict(stix_entity)],
            "from_playbook": False,
        }
    )


@pytest.fixture
def software_message() -> EnrichmentMessage:
    """An enrichment message for a Moxa EDS-518A switch on firmware 3.5."""
    return _message(Software(name="EDS-518A", vendor="Moxa", version="3.5"))


@pytest.fixture
def software_without_version_message() -> EnrichmentMessage:
    """An enrichment message for a Software observable with no version."""
    return _message(Software(name="EDS-518A", vendor="Moxa"))
