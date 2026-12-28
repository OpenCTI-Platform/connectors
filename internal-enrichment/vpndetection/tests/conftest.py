"""Pytest fixtures shared by all the tests."""

import os
import sys
from typing import Any

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import IPV4Address, IPV6Address  # noqa: E402


class TestConnectorSettings(ConnectorSettings):
    """Valid settings that read no environment variable and no `config.yml`."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"log_level": "error"},
                "vpndetection": {},
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    return TestConnectorSettings()


def build_message(value: str, entity_type: str = "IPv4-Addr") -> EnrichmentMessage:
    model = IPV6Address if entity_type == "IPv6-Addr" else IPV4Address
    stix_entity = model(value=value).to_stix2_object()
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-internal-id",
                "entity_type": entity_type,
                "objectMarking": [],
            },
            "stix_entity": dict(stix_entity),
            "stix_objects": [dict(stix_entity)],
            "from_playbook": False,
        }
    )
