from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from connectors_sdk.settings._settings_loader import _SettingsLoader
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "anyrun": {"api_key": "test-api-key"},
}


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build settings from a dict, without reading env vars or config.yml."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _build_settings_from_legacy_dict(settings_dict: dict[str, Any]):
    """Build settings from a dict that goes through the legacy sections migration."""
    return _build_settings(
        ConnectorSettings._migrate_legacy_config_sections(settings_dict)
    )


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "StixFile,Url",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "red",
                },
                "anyrun": {
                    "api_key": "test-api-key",
                    "enable_ioc": False,
                    "opt_timeout": 240,
                    "opt_network_connect": True,
                    "opt_network_fakenet": False,
                    "tor": False,
                    "geo": "fastest",
                    "mitm": False,
                    "residential_proxy": False,
                    "residential_proxy_geo": "fastest",
                    "privacy_type": "bylink",
                    "obj_ext_extension": True,
                    "env_locale": "en-US",
                    "os_type": "windows",
                    "env_version": "10",
                    "env_bitness": 64,
                    "env_type": "complete",
                    "obj_force_elevation": False,
                    "obj_ext_startfolder": "temp",
                    "obj_ext_browser": "Microsoft Edge",
                    "run_as_root": True,
                    "obj_ext_cmd": "--help",
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build_settings(settings_dict)

    assert settings.anyrun.api_key.get_secret_value() == "test-api-key"


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "ANY.RUN task"
    assert settings.connector.scope == ["StixFile", "Url"]
    assert settings.connector.auto is False
    assert settings.anyrun.model_dump() == {
        "api_key": settings.anyrun.api_key,
        "enable_ioc": True,
        # ANY.RUN uses a different timeout for each analysis type.
        "opt_timeout": None,
        "opt_network_connect": True,
        "opt_network_fakenet": False,
        "tor": False,
        "geo": "fastest",
        "mitm": False,
        "residential_proxy": False,
        "residential_proxy_geo": "fastest",
        "privacy_type": "bylink",
        "obj_ext_extension": True,
        "env_locale": "en-US",
        "os_type": "windows",
        "env_version": "10",
        "env_bitness": 64,
        "env_type": "complete",
        "obj_force_elevation": True,
        "obj_ext_startfolder": "temp",
        "obj_ext_browser": "Google Chrome",
        "run_as_root": True,
        "obj_ext_cmd": "",
    }


def test_settings_should_have_no_max_tlp_by_default():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.max_tlp is None


def test_settings_should_default_connector_id():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.id == "5e224cc3-a772-49d9-b16d-dd6cd56bf4bd"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080"},
                "anyrun": {"api_key": "test-api-key"},
            },
            id="missing_opencti_token",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"id": 123}},
            id="invalid_connector_id",
        ),
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
            },
            id="missing_anyrun_api_key",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "anyrun": {"api_key": "test-api-key", "os_type": "macos"},
            },
            id="invalid_os_type",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _build_settings(settings_dict)

    assert "Error validating configuration" in str(err.value)


def test_settings_should_ignore_empty_values():
    settings = _build_settings(
        {
            **MINIMAL_VALID_SETTINGS_DICT,
            "anyrun": {
                "api_key": "test-api-key",
                "enable_ioc": "",
                "opt_timeout": "",
                "obj_ext_cmd": "",
            },
        }
    )

    assert settings.anyrun.enable_ioc is True
    assert settings.anyrun.opt_timeout is None
    assert settings.anyrun.obj_ext_cmd == ""


LEGACY_SETTINGS_DICT = {
    **MINIMAL_VALID_SETTINGS_DICT,
    "anyrun_opt": {
        "opt_timeout": 240,
        "opt_network_connect": True,
        "opt_network_tor": True,
        "opt_network_geo": "US",
        "opt_network_mitm": True,
        "opt_network_residential_proxy": True,
        "opt_network_residential_proxy_geo": "AU",
        "opt_privacy_type": "public",
    },
    "anyrun_obj": {"obj_ext_extension": False},
    "anyrun_env": {"os_type": "linux", "env_locale": "Brazil"},
    "anyrun_windows_env": {
        "env_version": "11",
        "obj_ext_startfolder": "appdata",
        "obj_force_elevation": False,
    },
    "anyrun_linux_env": {
        "obj_ext_startfolder": "home",
        "obj_ext_cmd": "-v",
        "run_as_root": False,
        "obj_ext_browser": "Mozilla Firefox",
    },
    "anyrun_android_env": {"obj_ext_cmd": "android-cmd"},
}


def test_settings_should_migrate_legacy_config_sections():
    with pytest.warns(UserWarning, match="Deprecated section 'anyrun_opt'"):
        settings = _build_settings_from_legacy_dict(LEGACY_SETTINGS_DICT)

    anyrun = settings.anyrun
    assert anyrun.opt_timeout == 240
    assert anyrun.opt_network_connect is True
    assert anyrun.tor is True
    assert anyrun.geo == "US"
    assert anyrun.mitm is True
    assert anyrun.residential_proxy is True
    assert anyrun.residential_proxy_geo == "AU"
    assert anyrun.privacy_type == "public"
    assert anyrun.obj_ext_extension is False
    assert anyrun.env_locale == "Brazil"
    assert anyrun.os_type == "linux"


def test_settings_should_use_only_the_legacy_section_of_the_os_type():
    with pytest.warns(UserWarning):
        settings = _build_settings_from_legacy_dict(LEGACY_SETTINGS_DICT)

    anyrun = settings.anyrun
    # Values of the Linux section.
    assert anyrun.obj_ext_startfolder == "home"
    assert anyrun.obj_ext_cmd == "-v"
    assert anyrun.run_as_root is False
    assert anyrun.obj_ext_browser == "Mozilla Firefox"
    # Values of the other sections are ignored.
    assert anyrun.env_version == "10"
    assert anyrun.obj_force_elevation is True


def test_settings_should_prefer_anyrun_section_over_legacy_sections():
    with pytest.warns(UserWarning):
        settings = _build_settings_from_legacy_dict(
            {
                **LEGACY_SETTINGS_DICT,
                "anyrun": {
                    "api_key": "test-api-key",
                    "os_type": "windows",
                    "opt_timeout": 60,
                    "tor": False,
                },
            }
        )

    anyrun = settings.anyrun
    assert anyrun.os_type == "windows"
    assert anyrun.opt_timeout == 60
    assert anyrun.tor is False
    # The Windows section is the one used now.
    assert anyrun.env_version == "11"
    assert anyrun.obj_ext_startfolder == "appdata"
    assert anyrun.obj_force_elevation is False
    assert anyrun.obj_ext_cmd == ""


def test_settings_should_use_windows_legacy_section_when_os_type_is_not_set():
    with pytest.warns(UserWarning):
        settings = _build_settings_from_legacy_dict(
            {**LEGACY_SETTINGS_DICT, "anyrun_env": {"env_locale": "en-US"}}
        )

    assert settings.anyrun.os_type == "windows"
    assert settings.anyrun.obj_ext_startfolder == "appdata"
    assert settings.anyrun.run_as_root is True


def test_settings_should_load_legacy_config_yml(monkeypatch, tmp_path):
    """Check the real loading path: a config.yml with the old sections."""
    config_yml = tmp_path / "config.yml"
    config_yml.write_text(
        """
opencti:
  url: "http://localhost:8080"
  token: "test-token"
anyrun:
  api_key: "yaml-api-key"
anyrun_opt:
  opt_network_tor: true
anyrun_env:
  os_type: "windows"
anyrun_windows_env:
  env_bitness: "32"
anyrun_linux_env:
  run_as_root: false
""",
        encoding="utf-8",
    )
    monkeypatch.setattr(
        _SettingsLoader, "_get_config_yml_file_path", lambda: config_yml
    )
    for name in ("OPENCTI_URL", "OPENCTI_TOKEN", "ANYRUN_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANYRUN_ENV_LOCALE", "Brazil")

    with pytest.warns(UserWarning, match="Deprecated section"):
        settings = ConnectorSettings()

    assert settings.anyrun.api_key.get_secret_value() == "yaml-api-key"
    assert settings.anyrun.tor is True
    assert settings.anyrun.os_type == "windows"
    assert settings.anyrun.env_bitness == 32
    assert settings.anyrun.run_as_root is True
    assert settings.anyrun.env_locale == "Brazil"
