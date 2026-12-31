"""Tests of the settings, and of the connector created in `src/main.py`."""

import pytest
from conftest import build_settings
from connector import ConnectorSettings
from connector.connector import NvdSoftwareConnector
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector
from connectors_sdk.models.enums import TLPLevel


def test_the_default_settings_should_be_valid():
    settings = build_settings()
    assert settings.connector.scope == ["Software"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.GREEN
    assert settings.nvd_software.api_key is None
    assert settings.nvd_software.modified_within_days == 30


def test_the_environment_variables_should_be_read(monkeypatch):
    for name, value in {
        "OPENCTI_URL": "http://localhost:8080",
        "OPENCTI_TOKEN": "test",
        "CONNECTOR_AUTO": "true",
        "NVD_SOFTWARE_API_KEY": "secret",
        "NVD_SOFTWARE_MODIFIED_WITHIN_DAYS": "0",
        "NVD_SOFTWARE_CREATE_NOTE": "true",
    }.items():
        monkeypatch.setenv(name, value)

    settings = ConnectorSettings()

    assert settings.connector.auto is True
    assert settings.nvd_software.api_key.get_secret_value() == "secret"
    assert settings.nvd_software.modified_within_days == 0
    assert settings.nvd_software.create_note is True
    assert settings.nvd_software.max_products == 15


@pytest.mark.parametrize(
    "nvd",
    [
        {"max_products": 0},
        {"max_vulnerabilities": -1},
        {"api_base_url": "nvd"},
        {"modified_within_days": -1},
        {"modified_within_days": 121},  # NVD refuses more than 120 days
    ],
)
def test_invalid_settings_should_be_refused(nvd):
    with pytest.raises(ConfigValidationError):
        build_settings(nvd)


def test_the_processor_should_handle_the_default_scope():
    NvdSoftwareConnector(settings=build_settings())


def test_a_scope_without_processor_should_be_refused():
    with pytest.raises(ConfigValidationError):
        NvdSoftwareConnector(
            settings=build_settings(connector={"scope": "Software,IPv4-Addr"})
        )


def test_the_warnings_should_be_in_the_message_of_their_enrichment_only(monkeypatch):
    connector = NvdSoftwareConnector(settings=build_settings())
    connector.processor.warnings = []

    def callback(self, data):
        self.processor.warnings.extend(data["warnings"])
        return "Entity enriched with 12 objects"

    monkeypatch.setattr(InternalEnrichmentConnector, "callback", callback)
    assert connector.callback({"warnings": ["invalid CPE"]}) == (
        "Entity enriched with 12 objects. Warning: invalid CPE"
    )
    assert connector.callback({"warnings": []}) == "Entity enriched with 12 objects"
