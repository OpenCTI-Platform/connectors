# -*- coding: utf-8 -*-
"""CrowdSec connector settings unittest."""

from typing import Any

import pytest
from connectors_sdk import (
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel
from crowdsec.settings import ConnectorSettings


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict instead of env vars / `config.yml`."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def test_settings_should_use_internal_enrichment_settings_and_defaults():
    """Only the OpenCTI url/token and the CrowdSec key are required."""
    # Given / When
    settings = build_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "crowdsec": {"key": "test-api-key"},
        }
    )

    # Then
    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert settings.connector.type == "INTERNAL_ENRICHMENT"
    assert settings.connector.id
    assert settings.connector.name == "CrowdSec"
    assert settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.AMBER
    assert settings.connector.update_existing_data is False
    assert settings.crowdsec.key.get_secret_value() == "test-api-key"
    assert settings.crowdsec.api_version == "v2"
    assert settings.crowdsec.labels_scenario_name is True
    assert settings.crowdsec.labels_scenario_label is True
    assert settings.crowdsec.labels_scenario_color == "#2E2A14"
    assert settings.crowdsec.labels_cve is False
    assert settings.crowdsec.labels_mitre is False
    assert settings.crowdsec.labels_behavior is False
    assert settings.crowdsec.labels_reputation is False
    assert settings.crowdsec.indicator_create_from == []
    assert settings.crowdsec.attack_pattern_create_from_mitre is False
    assert settings.crowdsec.vulnerability_create_from_cve is True
    assert settings.crowdsec.create_note is False
    assert settings.crowdsec.create_sighting is True
    assert settings.crowdsec.create_targeted_countries_sightings is True
    assert settings.crowdsec.last_enrichment_date_in_description is True
    assert settings.crowdsec.min_delay_between_enrichments == 300


def test_settings_should_parse_comma_separated_lists():
    """`CONNECTOR_SCOPE` and `CROWDSEC_INDICATOR_CREATE_FROM` accept comma-separated strings."""
    settings = build_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "connector": {"scope": "IPv4-Addr"},
            "crowdsec": {
                "key": "test-api-key",
                "indicator_create_from": "malicious,suspicious,known",
            },
        }
    )

    assert settings.connector.scope == ["IPv4-Addr"]
    assert settings.crowdsec.indicator_create_from == [
        "malicious",
        "suspicious",
        "known",
    ]


def test_settings_should_migrate_deprecated_crowdsec_max_tlp_to_connector_max_tlp():
    """The deprecated `CROWDSEC_MAX_TLP` is moved to `CONNECTOR_MAX_TLP`."""
    with pytest.warns(UserWarning, match="crowdsec.max_tlp"):
        settings = build_settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "crowdsec": {"key": "test-api-key", "max_tlp": "TLP:RED"},
            }
        )

    assert settings.connector.max_tlp == TLPLevel.RED


def test_settings_should_prefer_connector_max_tlp_over_deprecated_crowdsec_max_tlp():
    """`CONNECTOR_MAX_TLP` wins over the deprecated `CROWDSEC_MAX_TLP`."""
    with pytest.warns(UserWarning, match="crowdsec.max_tlp"):
        settings = build_settings(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"max_tlp": "TLP:GREEN"},
                "crowdsec": {"key": "test-api-key", "max_tlp": "TLP:RED"},
            }
        )

    assert settings.connector.max_tlp == TLPLevel.GREEN


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {"opencti": {"url": "http://localhost:8080", "token": "test-token"}},
            id="missing_crowdsec_key",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:PORT", "token": "test-token"},
                "crowdsec": {"key": "test-api-key"},
            },
            id="invalid_opencti_url",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "crowdsec": {"key": "test-api-key", "api_version": "v1"},
            },
            id="unsupported_api_version",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "crowdsec": {
                    "key": "test-api-key",
                    "min_delay_between_enrichments": -1,
                },
            },
            id="negative_min_delay",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    """Invalid or incomplete settings are refused at startup."""
    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)
    assert "Error validating configuration" in str(err)


def test_settings_should_strip_quotes_from_key_and_indicator_create_from():
    """Compose examples keep literal quotes in env values, they must be ignored."""
    # Given / When
    settings = build_settings(
        {
            "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            "crowdsec": {
                "key": "'test-api-key'",
                "indicator_create_from": "'malicious,suspicious,known'",
            },
        }
    )

    # Then
    assert settings.crowdsec.key.get_secret_value() == "test-api-key"
    assert settings.crowdsec.indicator_create_from == [
        "malicious",
        "suspicious",
        "known",
    ]
