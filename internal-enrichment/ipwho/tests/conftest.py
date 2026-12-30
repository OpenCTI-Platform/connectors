import os
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import IPV4Address, IPV6Address  # noqa: E402

SETTINGS_DICT: dict[str, Any] = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "IPv4-Addr,IPv6-Addr",
        "log_level": "error",
        "auto": True,
    },
    "ipwho": {"api_base_url": "https://test.com", "api_key": "test-api-key"},
}


class StubConnectorSettings(ConnectorSettings):
    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(SETTINGS_DICT)


@pytest.fixture
def settings() -> ConnectorSettings:
    return StubConnectorSettings()


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock all heavy dependencies of OpenCTIConnectorHelper."""

    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


def build_message(
    value: str, entity_type: str = "IPv4-Addr", tlp: str | None = None
) -> EnrichmentMessage:
    """Build the enrichment message OpenCTI sends for an IP address.

    `tlp` is the TLP of the IP address, written as OpenCTI does (`TLP:GREEN`).
    """
    ip_class = IPV6Address if entity_type == "IPv6-Addr" else IPV4Address
    stix_entity = dict(ip_class(value=value).to_stix2_object())
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-internal-id",
                "entity_type": entity_type,
                "objectMarking": (
                    [{"definition_type": "TLP", "definition": tlp}] if tlp else []
                ),
            },
            "stix_entity": stix_entity,
            "stix_objects": [stix_entity],
            "from_playbook": False,
        }
    )


@pytest.fixture
def ipv4_message() -> EnrichmentMessage:
    return build_message("8.8.8.8")


@pytest.fixture
def ipv6_message() -> EnrichmentMessage:
    return build_message("2001:4860:4860::8888", "IPv6-Addr")
