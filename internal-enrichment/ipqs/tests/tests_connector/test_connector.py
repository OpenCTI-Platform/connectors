from typing import Any
from unittest.mock import MagicMock

import stix2
from connector import ConnectorSettings
from ipqs import IPQSConnector


def _fake_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        """Load a fake config dict instead of config.yml, .env or env vars."""

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _fake_helper() -> MagicMock:
    helper = MagicMock()
    helper.connect_confidence_level = 50
    return helper


def test_connector_should_read_typed_settings():
    # Given: Settings with every IPQS value set
    settings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080/", "token": "test-token"},
            "connector": {"max_tlp": "TLP:RED"},
            "ipqs": {
                "private_key": "test-private-key",
                "base_url": "https://ipqs.example.com/api/json/",
                "ip_add_relationships": True,
                "domain_add_relationships": True,
                "default_tlp": "green",
            },
        }
    )
    helper = _fake_helper()

    # When: We instantiate the connector
    connector = IPQSConnector(config=settings, helper=helper)

    # Then: The connector reads the values from the settings
    assert connector.config is settings
    assert connector.helper is helper
    assert connector.api_key == "test-private-key"
    assert connector.base_url == "https://ipqs.example.com/api/json/"
    assert connector.client.url == "https://ipqs.example.com/api/json"
    assert connector.client.session.headers["IPQS-KEY"] == "test-private-key"
    assert connector.octi_api_url == "http://localhost:8080"
    assert connector.ip_add_relationships is True
    assert connector.domain_add_relationships is True
    assert connector.default_tlp_string == "TLP:GREEN"
    assert connector.default_tlp_id == stix2.TLP_GREEN.id
    assert connector.max_tlp == "TLP:RED"
    assert connector.bundle == [connector.author]


def test_connector_should_apply_settings_defaults():
    # Given: Settings with only the required values
    settings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "ipqs": {"private_key": "test-private-key"},
        }
    )

    # When: We instantiate the connector
    connector = IPQSConnector(config=settings, helper=_fake_helper())

    # Then: The defaults of the settings apply
    assert connector.base_url == "https://ipqualityscore.com/api/json"
    assert connector.ip_add_relationships is False
    assert connector.domain_add_relationships is False
    assert connector.default_tlp_string == "TLP:CLEAR"
    assert connector.max_tlp == "TLP:AMBER"
