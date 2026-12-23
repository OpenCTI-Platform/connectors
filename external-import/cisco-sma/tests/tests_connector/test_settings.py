from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {},
    "cisco_sma": {"api_key": "test-api-key"},
}


class FakeConnectorSettings(ConnectorSettings):
    """Settings loaded from a dict, not from the environment or a file."""

    settings_dict: dict[str, Any] = {}

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(cls.settings_dict)


def build_settings(settings_dict: dict[str, Any]) -> FakeConnectorSettings:
    FakeConnectorSettings.settings_dict = settings_dict
    return FakeConnectorSettings()


def with_overrides(**sections: dict[str, Any]) -> dict[str, Any]:
    return {
        name: {**MINIMAL_VALID_SETTINGS_DICT[name], **sections.get(name, {})}
        for name in MINIMAL_VALID_SETTINGS_DICT
    }


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Cisco SMA",
                    "scope": "cisco-sma",
                    "log_level": "info",
                    "duration_period": "PT12H",
                },
                "cisco_sma": {
                    "api_key": "test-api-key",
                    "url": "https://example.com/feeds/",
                    "ioc_score": 80,
                    "marking": "TLP:RED",
                    "autorun_registry": True,
                    "banking_dns": True,
                    "dga_dns": True,
                    "dll_hijacking_dns": True,
                    "doc_net_com_dns": True,
                    "downloaded_pe_dns": True,
                    "dynamic_dns": True,
                    "irc_dns": True,
                    "modified_hosts_dns": True,
                    "parked_dns": True,
                    "public_ip_check_dns": True,
                    "ransomware_dns": False,
                    "rat_dns": False,
                    "scheduled_tasks": True,
                    "sinkholed_ip_dns": True,
                    "stolen_cert_dns": True,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = build_settings(settings_dict)
    assert isinstance(settings.to_helper_config(), dict)


def test_settings_should_apply_defaults():
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "CISCO-SMA"
    assert settings.connector.scope == ["Cisco sma"]
    assert settings.connector.duration_period == timedelta(hours=24)
    assert settings.cisco_sma.api_key.get_secret_value() == "test-api-key"
    assert settings.cisco_sma.url == "https://panacea.threatgrid.eu/api/v3/feeds/"
    assert settings.cisco_sma.ioc_score == 50
    assert settings.cisco_sma.marking == "TLP:AMBER+STRICT"
    assert settings.cisco_sma.ransomware_dns is True
    assert settings.cisco_sma.rat_dns is True
    assert settings.cisco_sma.banking_dns is False
    assert settings.cisco_sma.scheduled_tasks is False


def test_settings_should_default_connector_id():
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "0985ecc3-28f3-4183-be8e-62adfcca46e3"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "opencti": {"url": "http://localhost"}},
            id="missing_opencti_token",
        ),
        pytest.param(
            with_overrides(connector={"id": 123}),
            id="invalid_connector_id",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "cisco_sma": {}},
            id="missing_api_key",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)
    assert "Error validating configuration" in str(err.value)


def test_settings_should_migrate_deprecated_interval_to_duration_period():
    with pytest.warns(UserWarning, match="cisco_sma.interval"):
        settings = build_settings(with_overrides(cisco_sma={"interval": 6}))

    assert settings.connector.duration_period == timedelta(hours=6)


def test_settings_should_prefer_duration_period_over_deprecated_interval():
    with pytest.warns(UserWarning, match="Using only 'connector.duration_period'"):
        settings = build_settings(
            with_overrides(
                connector={"duration_period": "PT2H"}, cisco_sma={"interval": 6}
            )
        )

    assert settings.connector.duration_period == timedelta(hours=2)
