"""Pytest fixtures shared by all the tests."""

import os
import sys
from typing import Any

import pytest

# Let test files import "connector"/"siberkapan_client" the same way `main.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import (  # noqa: E402
    URL,
    BaseIdentifiedObject,
    DomainName,
    Hostname,
    IPV4Address,
)


class TestConnectorSettings(ConnectorSettings):
    """Valid `ConnectorSettings` for the tests, without environment variables or `config.yml`."""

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
                    "log_level": "error",
                },
            }
        )


@pytest.fixture
def connector_settings() -> TestConnectorSettings:
    """A fresh `TestConnectorSettings` for each test."""
    return TestConnectorSettings()


def build_message(entity: BaseIdentifiedObject, entity_type: str) -> EnrichmentMessage:
    """Build the enrichment message the connector gives to the processors."""
    stix_entity = entity.to_stix2_object()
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


@pytest.fixture
def ipv4_message() -> EnrichmentMessage:
    """An enrichment message for the IPv4 address `198.51.100.7`."""
    return build_message(IPV4Address(value="198.51.100.7"), "IPv4-Addr")


@pytest.fixture
def domain_message() -> EnrichmentMessage:
    """An enrichment message for the domain `login.bad-example.test`."""
    return build_message(DomainName(value="login.bad-example.test"), "Domain-Name")


@pytest.fixture
def hostname_message() -> EnrichmentMessage:
    """An enrichment message for the hostname `login.bad-example.test`."""
    return build_message(Hostname(value="login.bad-example.test"), "Hostname")


@pytest.fixture
def url_message() -> EnrichmentMessage:
    """An enrichment message for a URL on `login.bad-example.test`."""
    return build_message(URL(value="https://login.bad-example.test/signin"), "Url")
