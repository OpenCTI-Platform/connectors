from typing import Any

import pytest
from connector import ConnectorSettings, X509QuantumProcessor
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector
from connectors_sdk.models.enums import TLPLevel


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


def test_defaults_enrich_every_certificate_automatically():
    """The connector runs on every certificate, whatever its TLP, by default."""
    settings = build_settings({})

    assert settings.connector.scope == ["X509-Certificate"]
    assert settings.connector.auto is True
    assert settings.connector.auto_update is True
    assert settings.to_helper_config()["connector"]["auto_update"] is True
    assert settings.connector.max_tlp == TLPLevel.RED
    assert isinstance(settings.to_helper_config(), dict)


def test_connector_accepts_the_default_scope():
    """The processor handles every entity type of the default scope."""
    settings = build_settings({})

    connector = InternalEnrichmentConnector(
        settings=settings, enrichment_processors=[X509QuantumProcessor()]
    )

    assert connector.settings == settings


def test_connector_accepts_the_catalog_default_scope_sent_as_json():
    """A catalog deploy with default settings starts.

    The array default of CONNECTOR_SCOPE may reach the connector as the JSON
    string '["X509-Certificate"]'.
    """
    settings = build_settings({"scope": '["X509-Certificate"]'})

    assert settings.connector.scope == ["X509-Certificate"]
    connector = InternalEnrichmentConnector(
        settings=settings, enrichment_processors=[X509QuantumProcessor()]
    )

    assert connector.settings == settings


def test_connector_refuses_a_scope_without_processor():
    """A scope type that no processor handles stops the connector."""
    settings = build_settings({"scope": "X509-Certificate,IPv4-Addr"})

    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=settings, enrichment_processors=[X509QuantumProcessor()]
        )
