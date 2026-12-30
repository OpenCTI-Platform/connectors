import os
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402


def build_settings(**misp: Any) -> ConnectorSettings:
    """Valid settings that read neither the environment nor `config.yml`."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id", "log_level": "error"},
                    "misp": {
                        "url": "https://misp.example.com",
                        "api_key": "test-api-key",
                        **misp,
                    },
                }
            )

    return FakeConnectorSettings()


def build_message(
    stix_entity: dict[str, Any],
    entity_type: str,
    object_marking: list[dict[str, Any]] | None = None,
) -> EnrichmentMessage:
    """An enrichment message as `InternalEnrichmentConnector` gives it to a processor."""
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-internal-id",
                "entity_type": entity_type,
                "objectMarking": object_marking or [],
            },
            "stix_entity": stix_entity,
            "stix_objects": [stix_entity],
            "from_playbook": False,
        }
    )


@pytest.fixture
def connector_settings() -> ConnectorSettings:
    return build_settings()


@pytest.fixture(autouse=True)
def mock_pymisp(monkeypatch):
    """Never connect to MISP: PyMISP checks the connection when it is created."""
    monkeypatch.setattr("connector.misp_client.PyMISP", MagicMock())
