from typing import Any

import pytest
from conftest import build_settings
from connector import ConnectorSettings
from connector.enrichment_processors import MispProcessor
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector


def test_connector_settings_is_instantiated():
    settings = build_settings()

    assert isinstance(settings, ConnectorSettings)
    assert isinstance(settings.to_helper_config(), dict)


def test_connector_accepts_the_default_scope():
    settings = build_settings()

    connector = InternalEnrichmentConnector(
        settings=settings, enrichment_processors=[MispProcessor()]
    )

    assert connector.settings == settings


def test_connector_refuses_a_scope_without_processor():
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "connector": {"id": "connector-id", "scope": "IPv4-Addr,Malware"},
                    "misp": {"url": "https://misp.example.com", "api_key": "key"},
                }
            )

    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=FakeConnectorSettings(), enrichment_processors=[MispProcessor()]
        )
