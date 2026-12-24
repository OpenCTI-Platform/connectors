import copy
import warnings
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
    FakeConnectorSettings.settings_dict = copy.deepcopy(settings_dict)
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
    with pytest.raises(ConfigValidationError, match="Error validating configuration"):
        build_settings(settings_dict)


@pytest.mark.parametrize("ioc_score", [-1, 101])
def test_settings_should_reject_ioc_score_out_of_range(ioc_score):
    with pytest.raises(ConfigValidationError):
        build_settings(with_overrides(cisco_sma={"ioc_score": ioc_score}))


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


# `cisco_sma` section of the legacy `config.yml.sample`, with non-default values.
LEGACY_CISCO_SMA_SECTION = {
    "api_key": "test-api-key",
    "ioc_score": 60,
    "autorun-registry": True,
    "banking-dns": True,
    "dga-dns": True,
    "dll-hijacking-dns": True,
    "doc-net-com-dns": True,
    "downloaded-pe-dns": True,
    "dynamic-dns": True,
    "irc-dns": True,
    "modified-hosts-dns": True,
    "parked-dns": True,
    "public-ip-check-dns": True,
    "ransomware-dns": False,
    "rat-dns": False,
    "scheduled-tasks": True,
    "sinkholed-ip-dns": True,
    "stolen-cert-dns": True,
    "interval": 12,
    "marking_definition": "TLP:RED",
}


def test_settings_should_accept_legacy_config_yml_keys():
    with pytest.warns(UserWarning, match="cisco_sma.banking-dns"):
        settings = build_settings(
            with_overrides(cisco_sma=copy.deepcopy(LEGACY_CISCO_SMA_SECTION))
        )

    cisco_sma = settings.cisco_sma
    hyphenated = [k for k in LEGACY_CISCO_SMA_SECTION if "-" in k]
    assert len(hyphenated) == 16
    for key in hyphenated:
        # Every value differs from the default, so a silently ignored key fails here.
        assert (
            getattr(cisco_sma, key.replace("-", "_")) is LEGACY_CISCO_SMA_SECTION[key]
        )
    assert cisco_sma.marking == "TLP:RED"
    assert cisco_sma.ioc_score == 60
    assert settings.connector.duration_period == timedelta(hours=12)


def test_settings_should_prefer_new_name_over_hyphenated_key():
    with pytest.warns(UserWarning, match="Using only 'cisco_sma.banking_dns'"):
        settings = build_settings(
            with_overrides(cisco_sma={"banking-dns": True, "banking_dns": False})
        )

    assert settings.cisco_sma.banking_dns is False


def test_settings_should_accept_new_names_without_warning():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        settings = build_settings(
            with_overrides(cisco_sma={"banking_dns": True, "marking": "TLP:RED"})
        )

    assert settings.cisco_sma.banking_dns is True
    assert settings.cisco_sma.marking == "TLP:RED"


def test_settings_should_prefer_marking_over_deprecated_marking_definition():
    with pytest.warns(UserWarning, match="Using only 'cisco_sma.marking'"):
        settings = build_settings(
            with_overrides(
                cisco_sma={"marking": "TLP:GREEN", "marking_definition": "TLP:RED"}
            )
        )

    assert settings.cisco_sma.marking == "TLP:GREEN"
