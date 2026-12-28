from typing import Any

import pytest
from connector import ConnectorSettings, IPProcessor
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector


def build_settings(connector_config: dict[str, Any]) -> ConnectorSettings:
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


def test_connector_accepts_the_default_scope():
    settings = build_settings({})
    connector = InternalEnrichmentConnector(
        settings=settings, enrichment_processors=[IPProcessor()]
    )
    assert connector.settings == settings


def test_connector_refuses_a_scope_without_processor():
    settings = build_settings({"scope": "IPv4-Addr,Domain-Name"})
    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=settings, enrichment_processors=[IPProcessor()]
        )
