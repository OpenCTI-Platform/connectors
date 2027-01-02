"""Tests of the configuration."""

from typing import Any

import pytest
from conftest import StubConnectorSettings
from connector import ConnectorSettings
from connectors_sdk.settings.exceptions import ConfigValidationError


def test_default_settings():
    settings = StubConnectorSettings()

    assert settings.connector.scope == ["Domain-Name", "Hostname"]
    assert settings.connector.name == "NRD Lookup Table"


def test_settings_without_opencti_are_rejected():
    class NoPlatform(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler({"connector": {"id": "connector-id"}})

    with pytest.raises(ConfigValidationError):
        NoPlatform()
