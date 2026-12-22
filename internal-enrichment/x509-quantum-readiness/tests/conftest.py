"""Pytest fixtures shared by all the tests."""

import os
import sys
from typing import Any

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402

CERTIFICATE_ID = "x509-certificate--463d7b2a-8516-5a50-a3d7-6f801465d5de"


class TestConnectorSettings(ConnectorSettings):
    """Valid `ConnectorSettings` that read no environment variable or file."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"id": "connector-id", "log_level": "error"},
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    """A fresh `TestConnectorSettings` for each test."""
    return TestConnectorSettings()


def build_message(from_playbook: bool = False, **certificate: Any) -> EnrichmentMessage:
    """Build the enrichment message of an X.509 certificate."""
    stix_entity = {
        "type": "x509-certificate",
        "spec_version": "2.1",
        "id": CERTIFICATE_ID,
        **certificate,
    }
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-internal-id",
                "entity_type": "X509-Certificate",
                "objectMarking": [],
            },
            "stix_entity": stix_entity,
            "stix_objects": [stix_entity],
            "from_playbook": from_playbook,
        }
    )
