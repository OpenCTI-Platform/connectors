from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import ConfigValidationError
from connectors_sdk.models.enums import TLPLevel

OPENCTI = {"url": "http://localhost:8080", "token": "test-token"}


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_minimal_settings():
    settings = build_settings({"opencti": OPENCTI, "otilabs": {"api_key": "k"}})
    assert settings.otilabs.api_key.get_secret_value() == "k"
    assert str(settings.otilabs.api_base_url) == "https://oti-labs.com/"
    assert settings.otilabs.tlp_level == "clear"
    assert settings.connector.scope == ["Domain-Name", "Hostname"]
    assert settings.connector.max_tlp == TLPLevel.GREEN
    assert settings.connector.auto is False


@pytest.mark.parametrize(
    "otilabs", [{}, {"api_key": "k", "tlp_level": "purple"}], ids=["no key", "bad TLP"]
)
def test_invalid_settings_are_refused(otilabs):
    with pytest.raises(ConfigValidationError):
        build_settings({"opencti": OPENCTI, "otilabs": otilabs})
