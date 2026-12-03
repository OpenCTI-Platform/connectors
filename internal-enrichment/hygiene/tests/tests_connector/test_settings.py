from typing import Any

import pytest
import yaml
from connectors_sdk import (
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)
from connectors_sdk.models.enums import TLPLevel
from src import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Test Hygiene",
        "scope": "IPv4-Addr,Domain-Name",
        "log_level": "debug",
        "auto": False,
        "max_tlp": "green",
    },
    "hygiene": {
        "warninglists_slow_search": True,
        "label_name": "test-label",
        "label_color": "#000000",
        "label_parent_name": "test-label-parent",
        "label_parent_color": "#ffffff",
        "enrich_subdomains": True,
        "max_workers": 10,
    },
}


def _settings_class(settings_dict: dict[str, Any]) -> type[ConnectorSettings]:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings


def test_settings_should_be_internal_enrichment_connector_settings():
    assert issubclass(ConnectorSettings, BaseInternalEnrichmentConnectorSettings)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _settings_class(settings_dict)()

    assert isinstance(settings.to_helper_config(), dict)


def test_settings_should_keep_the_given_values():
    settings = _settings_class(FULL_VALID_SETTINGS_DICT)()

    assert settings.connector.id == "connector-id"
    assert settings.connector.name == "Test Hygiene"
    assert settings.connector.scope == ["IPv4-Addr", "Domain-Name"]
    assert settings.connector.log_level == "debug"
    assert settings.connector.auto is False
    assert settings.connector.max_tlp == TLPLevel.GREEN
    assert settings.hygiene.warninglists_slow_search is True
    assert settings.hygiene.label_name == "test-label"
    assert settings.hygiene.label_color == "#000000"
    assert settings.hygiene.label_parent_name == "test-label-parent"
    assert settings.hygiene.label_parent_color == "#ffffff"
    assert settings.hygiene.enrich_subdomains is True
    assert settings.hygiene.max_workers == 10


def test_settings_should_apply_defaults():
    settings = _settings_class(MINIMAL_VALID_SETTINGS_DICT)()

    assert settings.connector.name == "Hygiene"
    assert settings.connector.scope == [
        "IPv4-Addr",
        "IPv6-Addr",
        "Artifact",
        "Domain-Name",
        "StixFile",
        "Indicator",
    ]
    assert settings.connector.log_level == "error"
    # The legacy default of the connector, not the SDK one (False)
    assert settings.connector.auto is True
    assert settings.hygiene.warninglists_slow_search is False
    assert settings.hygiene.label_name == "hygiene"
    assert settings.hygiene.label_color == "#fc0341"
    assert settings.hygiene.label_parent_name == "hygiene_parent"
    assert settings.hygiene.label_parent_color == "#fc0341"
    assert settings.hygiene.enrich_subdomains is False
    assert settings.hygiene.max_workers == 100


def test_settings_should_load_the_sample_config(sample_config_path):
    # Copied as `config.yml`, the sample must start the connector with the defaults
    settings_dict = yaml.safe_load(sample_config_path.read_text())

    settings = _settings_class(settings_dict)()

    assert settings.hygiene.label_name == "hygiene"
    assert settings.connector.auto is True


def test_settings_should_use_the_default_of_an_empty_value():
    # `HYGIENE_X=` in an environment file means "use the default"
    settings = _settings_class(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "hygiene": {
                "label_name": "",
                "enrich_subdomains": "",
                "max_workers": "",
            },
        }
    )()

    assert settings.hygiene.label_name == "hygiene"
    assert settings.hygiene.enrich_subdomains is False
    assert settings.hygiene.max_workers == 100


def test_settings_should_strip_labels():
    settings = _settings_class(
        {**MINIMAL_VALID_SETTINGS_DICT, "hygiene": {"label_name": " my-label "}}
    )()

    assert settings.hygiene.label_name == "my-label"


def test_settings_should_default_connector_id():
    # The identity of the connector in OpenCTI must not change
    settings = _settings_class(MINIMAL_VALID_SETTINGS_DICT)()

    assert settings.connector.id == "hygiene--c5079b30-4c65-45f0-b02c-eb51a3794b82"


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {"opencti": {"url": "http://localhost:8080"}}, id="missing_opencti_token"
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"id": 123}},
            id="connector_id_is_not_a_string",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"log_level": "verbose"}},
            id="invalid_log_level",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "hygiene": {"label_name": "   "}},
            id="blank_label_name",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "hygiene": {"label_parent_color": "  "}},
            id="blank_label_parent_color",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "hygiene": {"max_workers": 0}},
            id="max_workers_too_low",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "hygiene": {"max_workers": 501}},
            id="max_workers_too_high",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _settings_class(settings_dict)()

    assert "Error validating configuration" in str(err.value)
