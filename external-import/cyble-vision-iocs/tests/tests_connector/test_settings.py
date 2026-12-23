from datetime import timedelta

import pytest
from conftest import REMOVE, make_settings
from connectors_sdk import ConfigValidationError


def test_defaults(connector_settings):
    cfg = connector_settings.cyble_vision_iocs
    assert cfg.api_token.get_secret_value() == "test-api-token"
    assert cfg.ioc_types == [
        "Domain",
        "Email",
        "FileHash-MD5",
        "FileHash-SHA1",
        "FileHash-SHA256",
        "IPv4",
        "IPv6",
        "URL",
        "Wallet-Address",
    ]
    assert (cfg.min_risk_score, cfg.max_risk_score) == (70, 100)
    assert cfg.confidence_ratings == []
    assert cfg.regions == cfg.industries == cfg.country_codes == []
    assert cfg.threat_actors == cfg.malware == cfg.behaviour_tags == []
    assert cfg.window_size == timedelta(hours=1)
    assert cfg.indicator_validity == timedelta(days=30)
    assert cfg.create_observables is True
    assert connector_settings.connector.id == "connector-id"


def test_filters_accept_strings_lists_and_json_arrays():
    settings = make_settings(
        {
            "cyble_vision_iocs": {
                "ioc_types": "Domain, IPv4",
                "regions": ["Europe & UK", "North America (NA)"],
                "industries": '["BFSI", "Healthcare"]',
                "country_codes": "IN,US",
                "confidence_ratings": "High",
                "threat_actors": "Lazarus Group, APT28",
            }
        }
    )
    cfg = settings.cyble_vision_iocs
    assert cfg.ioc_types == ["Domain", "IPv4"]
    assert cfg.regions == ["Europe & UK", "North America (NA)"]
    assert cfg.industries == ["BFSI", "Healthcare"]
    assert cfg.country_codes == ["IN", "US"]
    assert cfg.confidence_ratings == ["High"]
    assert cfg.threat_actors == ["Lazarus Group", "APT28"]


@pytest.mark.parametrize(
    "overrides, field",
    [
        pytest.param({"api_token": REMOVE}, "api_token", id="missing_token"),
        pytest.param({"ioc_types": ""}, "ioc_types", id="no_ioc_types"),
        pytest.param({"ioc_types": "Domain,Hostname"}, "ioc_types", id="bad_type"),
        pytest.param({"regions": "Antarctica"}, "regions", id="bad_region"),
        pytest.param({"industries": "Gaming"}, "industries", id="bad_industry"),
        pytest.param({"country_codes": "XX"}, "country_codes", id="bad_country"),
        pytest.param(
            {"confidence_ratings": "Very High"}, "confidence_ratings", id="bad_rating"
        ),
        pytest.param({"min_risk_score": 101}, "min_risk_score", id="min_over_100"),
        pytest.param({"max_risk_score": -1}, "max_risk_score", id="max_below_0"),
        pytest.param(
            {"min_risk_score": 90, "max_risk_score": 80},
            "min_risk_score must not be greater",
            id="min_above_max",
        ),
        pytest.param({"window_size": "PT0S"}, "window_size", id="zero_window"),
    ],
)
def test_invalid_settings_are_rejected(overrides, field):
    with pytest.raises(ConfigValidationError) as err:
        make_settings({"cyble_vision_iocs": overrides})
    assert field in str(err.value.__cause__)


@pytest.mark.parametrize("value", [None, "", " "], ids=["null", "empty", "blank"])
def test_empty_indicator_validity_means_no_expiry(value):
    # An empty environment variable arrives as "".
    settings = make_settings({"cyble_vision_iocs": {"indicator_validity": value}})
    assert settings.cyble_vision_iocs.indicator_validity is None
