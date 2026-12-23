import copy
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from crowdsec.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "crowdsec": {"key": "test-key"},
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "IPv4-Addr",
        "log_level": "error",
        "duration_period": "PT5M",
    },
    "crowdsec": {
        "key": "test-key",
        "enrichment_threshold_per_import": 10,
        "max_tlp": "TLP:GREEN",
        "tlp_level": "red",
        "create_note": False,
        "create_sighting": False,
        "vulnerability_create_from_cve": False,
        "min_delay_between_enrichments": 60,
        "last_enrichment_date_in_description": False,
        "create_targeted_countries_sightings": True,
        "indicator_create_from": "malicious,safe",
        "attack_pattern_create_from_mitre": False,
        "import_query_since": 1,
        "import_query": "reputation:malicious",
        "labels_scenario_name": False,
        "labels_scenario_label": True,
        "labels_scenario_color": "#000001",
        "labels_cve": False,
        "labels_cve_color": "#000002",
        "labels_behavior": True,
        "labels_behavior_color": "#000003",
        "labels_mitre": False,
        "labels_mitre_color": "#000004",
        "labels_reputation": False,
        "labels_reputation_malicious_color": "#000005",
        "labels_reputation_suspicious_color": "#000006",
        "labels_reputation_safe_color": "#000007",
        "labels_reputation_known_color": "#000008",
    },
}


def _settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(copy.deepcopy(settings_dict))

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _settings(settings_dict)
    assert isinstance(settings, ConnectorSettings)


def test_settings_should_apply_full_input():
    settings = _settings(FULL_VALID_SETTINGS_DICT)

    assert settings.connector.duration_period == timedelta(minutes=5)
    assert settings.connector.scope == ["IPv4-Addr"]
    assert settings.crowdsec.key.get_secret_value() == "test-key"
    assert settings.crowdsec.indicator_create_from == ["malicious", "safe"]
    assert settings.crowdsec.import_query_since == 1
    assert settings.crowdsec.labels_reputation_known_color == "#000008"


def test_settings_should_apply_defaults():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "CrowdSec Import"
    assert settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]
    assert settings.connector.duration_period == timedelta(hours=24)
    crowdsec = settings.crowdsec
    assert crowdsec.enrichment_threshold_per_import == 2000
    assert crowdsec.max_tlp == "TLP:AMBER"
    assert crowdsec.tlp_level == "amber"
    assert crowdsec.create_note is True
    assert crowdsec.create_sighting is True
    assert crowdsec.vulnerability_create_from_cve is True
    assert crowdsec.min_delay_between_enrichments == 86400
    assert crowdsec.last_enrichment_date_in_description is True
    assert crowdsec.create_targeted_countries_sightings is False
    assert crowdsec.indicator_create_from == ["malicious", "suspicious", "known"]
    assert crowdsec.attack_pattern_create_from_mitre is True
    assert crowdsec.import_query_since == 24
    assert crowdsec.import_query == 'behaviors.label:"SSH Bruteforce"'
    assert crowdsec.labels_scenario_name is True
    assert crowdsec.labels_scenario_label is False
    assert crowdsec.labels_scenario_color == "#2E2A14"
    assert crowdsec.labels_cve is True
    assert crowdsec.labels_cve_color == "#800080"
    assert crowdsec.labels_behavior is False
    assert crowdsec.labels_behavior_color == "#808000"
    assert crowdsec.labels_mitre is True
    assert crowdsec.labels_mitre_color == "#000080"
    assert crowdsec.labels_reputation is True
    assert crowdsec.labels_reputation_malicious_color == "#FF0000"
    assert crowdsec.labels_reputation_suspicious_color == "#FFA500"
    assert crowdsec.labels_reputation_safe_color == "#00BFFF"
    assert crowdsec.labels_reputation_known_color == "#808080"


def test_settings_should_default_connector_id():
    settings = _settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "973ab06d-e231-4bdf-86e4-52f0d658d963"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "crowdsec": {"key": "test-key"},
            },
            id="missing_opencti_token",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "connector": {"id": 123456},
            },
            id="invalid_connector_id",
        ),
        pytest.param(
            {"opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"]},
            id="missing_crowdsec_key",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        _settings(settings_dict)


def test_settings_should_strip_quotes_like_the_legacy_loader():
    quoted = {
        "key": "'quoted-key'",
        "max_tlp": '"tlp:green"',
        "tlp_level": "'AMBER+Strict'",
        "indicator_create_from": "'malicious','safe'",
        "labels_scenario_color": "'#000001'",
        "labels_cve_color": '"#000002"',
        "labels_behavior_color": "'#000003'",
        "labels_mitre_color": '"#000004"',
        "labels_reputation_malicious_color": "'#000005'",
        "labels_reputation_suspicious_color": '"#000006"',
        "labels_reputation_safe_color": "'#000007'",
        "labels_reputation_known_color": '"#000008"',
    }

    crowdsec = _settings({**MINIMAL_VALID_SETTINGS_DICT, "crowdsec": quoted}).crowdsec

    assert crowdsec.key.get_secret_value() == "quoted-key"
    assert crowdsec.max_tlp == "TLP:GREEN"
    assert crowdsec.tlp_level == "amber+strict"
    assert crowdsec.indicator_create_from == ["malicious", "safe"]
    assert crowdsec.labels_scenario_color == "#000001"
    assert crowdsec.labels_cve_color == "#000002"
    assert crowdsec.labels_behavior_color == "#000003"
    assert crowdsec.labels_mitre_color == "#000004"
    assert crowdsec.labels_reputation_malicious_color == "#000005"
    assert crowdsec.labels_reputation_suspicious_color == "#000006"
    assert crowdsec.labels_reputation_safe_color == "#000007"
    assert crowdsec.labels_reputation_known_color == "#000008"


def test_settings_should_keep_a_json_array_for_indicator_create_from():
    settings = _settings(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "crowdsec": {"key": "k", "indicator_create_from": '["known", "safe"]'},
        }
    )

    assert settings.crowdsec.indicator_create_from == ["known", "safe"]


@pytest.mark.parametrize(
    "crowdsec",
    [
        pytest.param({"max_tlp": "TLP:PURPLE"}, id="invalid_max_tlp"),
        pytest.param({"tlp_level": "purple"}, id="invalid_tlp_level"),
        pytest.param({"enrichment_threshold_per_import": 0}, id="zero_threshold"),
        pytest.param({"import_query_since": 0}, id="zero_import_query_since"),
        pytest.param({"min_delay_between_enrichments": -1}, id="negative_delay"),
    ],
)
def test_settings_should_reject_out_of_range_values(crowdsec):
    with pytest.raises(ConfigValidationError):
        _settings({**MINIMAL_VALID_SETTINGS_DICT, "crowdsec": {"key": "k", **crowdsec}})
