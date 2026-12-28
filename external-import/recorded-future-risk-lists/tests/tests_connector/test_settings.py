from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorSettings,
    ConfigValidationError,
)


def test_settings_should_be_external_import_connector_settings():
    """
    Test that `ConnectorSettings` is an implementation of `BaseExternalImportConnectorSettings`
    (from `connectors-sdk`), the settings base class dedicated to `EXTERNAL_IMPORT` connectors.
    """
    assert issubclass(ConnectorSettings, BaseExternalImportConnectorSettings) is True


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "recorded_future_risk_lists": {
                    "token": "test-token",
                    "tlp": "clear",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "recorded_future_risk_lists": {
                    "token": "test-token",
                },
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) accepts valid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake but valid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    """

    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    settings = FakeConnectorSettings()

    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.recorded_future_risk_lists, BaseConfigModel) is True


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:PORT",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "recorded_future_risk_lists": {
                    "token": "test-token",
                    "tlp": "clear",
                },
            },
            "opencti.url",
            id="invalid_opencti_url",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "test, connector",
                    "log_level": "error",
                    "duration_period": "PT5M",
                },
                "recorded_future_risk_lists": {
                    "tlp": "clear",
                    # "token" is missing, and has no default -- must raise.
                },
            },
            "recorded_future_risk_lists.token",
            id="missing_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "recorded_future_risk_lists": {"token": ""},
            },
            "recorded_future_risk_lists.token",
            id="empty_token",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "recorded_future_risk_lists": {
                    "token": "test-token",
                    "risk_lists": "ip,asn",
                },
            },
            "recorded_future_risk_lists.risk_lists",
            id="unknown_risk_list",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) raises on invalid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake and invalid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    :param field_name: The dotted path (e.g. "template.api_key") of the field expected to fail validation
    """

    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()

    assert "Error validating configuration" in str(err.value)
    # The original pydantic error, naming the exact field that failed, is kept
    # as this exception's `__cause__` (see `ConnectorSettings.__init__`).
    assert field_name in str(err.value.__cause__)


def _settings(recorded_future_risk_lists):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "t"},
                    "recorded_future_risk_lists": {
                        "token": "t",
                        **recorded_future_risk_lists,
                    },
                }
            )

    return FakeConnectorSettings().recorded_future_risk_lists


def test_empty_threshold_imports_every_entry():
    """`RISK_LIST_THRESHOLD=` (empty env var) means no threshold."""
    assert _settings({"risk_list_threshold": ""}).risk_list_threshold is None


def test_legacy_related_entities_value_is_accepted():
    """The legacy default, with Hash and URL, still validates."""
    config = _settings(
        {
            "risklist_related_entities": "Malware,Hash,URL,Threat Actor,MitreAttackIdentifier"
        }
    )

    assert len(config.risklist_related_entities) == 5
