"""Tests of the connector created in `src/main.py`: the scope and the processors match."""

from typing import Any

import pytest
from connector import ConnectorSettings
from connector.enrichment_processors import DomainProcessor, IPv4Processor
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector


def build_settings(connector_config: dict[str, Any]) -> ConnectorSettings:
    """Build valid settings with the given `connector` section."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "connector": connector_config,
                }
            )

    return FakeConnectorSettings()


def test_connector_should_accept_the_default_scope():
    settings = build_settings({})
    connector = InternalEnrichmentConnector(
        settings=settings,
        enrichment_processors=[IPv4Processor(), DomainProcessor()],
    )
    assert connector.settings == settings


def test_connector_should_refuse_a_scope_without_processor():
    settings = build_settings({"scope": "IPv4-Addr,StixFile"})
    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=settings,
            enrichment_processors=[IPv4Processor(), DomainProcessor()],
        )
