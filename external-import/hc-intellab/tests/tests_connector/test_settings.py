import copy
from datetime import timedelta

import pytest
from conftest import VALID_SETTINGS, settings_from
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorSettings,
    ConfigValidationError,
)


def with_hc(**overrides):
    config = copy.deepcopy(VALID_SETTINGS)
    config["hc_intellab"].update(overrides)
    return config


def test_settings_are_external_import_settings():
    assert issubclass(ConnectorSettings, BaseExternalImportConnectorSettings)


def test_minimal_settings_use_the_defaults():
    settings = settings_from(
        {
            "opencti": VALID_SETTINGS["opencti"],
            "hc_intellab": VALID_SETTINGS["hc_intellab"],
        }
    )

    assert settings.connector.name == "HC IntelLab"
    assert settings.connector.duration_period == timedelta(hours=1)
    assert settings.hc_intellab.page_size == 100
    assert settings.hc_intellab.full_sync_period == timedelta(days=7)
    assert settings.hc_intellab.deletions == "ignore"
    assert settings.hc_intellab.author_name == "HC IntelLab"
    assert settings.hc_intellab.tlp_level.value == "amber"


def test_the_export_key_is_secret(connector_settings):
    assert "test-export-key" not in repr(connector_settings.hc_intellab)
    assert (
        connector_settings.hc_intellab.export_key.get_secret_value()
        == "test-export-key"
    )


@pytest.mark.parametrize(
    "overrides",
    [
        pytest.param({"export_key": None}, id="missing_export_key"),
        pytest.param({"api_url": "not a url"}, id="invalid_api_url"),
        pytest.param({"page_size": 0}, id="page_size_too_small"),
        pytest.param({"page_size": 501}, id="page_size_too_large"),
        pytest.param({"deletions": "purge"}, id="unknown_deletions_mode"),
    ],
)
def test_invalid_settings_are_rejected(overrides):
    config = with_hc(**overrides)
    config["hc_intellab"] = {
        k: v for k, v in config["hc_intellab"].items() if v is not None
    }

    with pytest.raises(ConfigValidationError):
        settings_from(config)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(VALID_SETTINGS, id="full_valid_settings_dict"),
        pytest.param(
            {
                "opencti": VALID_SETTINGS["opencti"],
                "hc_intellab": VALID_SETTINGS["hc_intellab"],
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler):
            return handler(copy.deepcopy(settings_dict))

    settings = FakeConnectorSettings()

    assert isinstance(settings.opencti, BaseConfigModel)
    assert isinstance(settings.connector, BaseConfigModel)
    assert isinstance(settings.hc_intellab, BaseConfigModel)
    assert str(settings.hc_intellab.api_url) == VALID_SETTINGS["hc_intellab"]["api_url"]
