"""Startup wiring: validated settings must reach the helper and the AssemblyLine client."""

from typing import Any
from unittest.mock import MagicMock, patch

from connector import AssemblyLineConnector, ConnectorSettings
from connectors_sdk.models.enums import TLPLevel


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_connector_is_wired_from_validated_settings():
    settings = _build_settings(
        {
            "opencti": {"url": "http://opencti:8080/", "token": "octi-token"},
            "assemblyline": {
                "url": "https://assemblyline.example.com/",
                "user": "admin",
                "apikey": "al-key",
                "verify_ssl": False,
                "max_tlp": "TLP:RED",  # deprecated, migrated to connector.max_tlp
            },
        }
    )
    helper = MagicMock()

    with patch("connector.connector.get_client") as get_client, patch.object(
        AssemblyLineConnector, "_get_assemblyline_identity"
    ):
        connector = AssemblyLineConnector(config=settings, helper=helper)

    # What main.py hands to OpenCTIConnectorHelper
    helper_config = settings.to_helper_config()
    assert helper_config["opencti"]["token"] == "octi-token"
    assert helper_config["connector"]["scope"] == "Artifact,StixFile"
    assert connector.helper is helper

    # Secrets unwrapped, trailing slashes stripped
    assert connector.opencti_url == "http://opencti:8080"
    assert connector.opencti_token == "octi-token"
    assert connector.assemblyline_url == "https://assemblyline.example.com"
    assert connector.assemblyline_apikey == "al-key"

    # Migrated max TLP and the AssemblyLine client built from the settings
    assert connector.assemblyline_max_tlp == TLPLevel.RED
    get_client.assert_called_once_with(
        "https://assemblyline.example.com",
        apikey=("admin", "al-key"),
        verify=False,
    )
