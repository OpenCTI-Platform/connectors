from typing import Any
from unittest.mock import MagicMock

import pytest
from anyrun_sandbox import AnyRunSandbox
from opencti_client import OpenCTI
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock all heavy I/O operations within the `OpenCTIConnectorHelper`."""
    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


class StubConnectorSettings(ConnectorSettings):
    """`ConnectorSettings` with fixed values, without env vars or config.yml."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-opencti-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "ANY.RUN Sandbox",
                    "scope": "StixFile,Url",
                    "log_level": "error",
                    "auto": False,
                },
                "anyrun": {
                    "api_key": "test-anyrun-api-key",
                    "enable_ioc": False,
                    "opt_timeout": 240,
                    "opt_network_connect": True,
                    "opt_network_fakenet": False,
                    "tor": True,
                    "geo": "US",
                    "mitm": False,
                    "residential_proxy": True,
                    "residential_proxy_geo": "AU",
                    "privacy_type": "bylink",
                    "obj_ext_extension": True,
                    "env_locale": "en-US",
                    "os_type": "windows",
                    "env_version": "10",
                    "env_bitness": "64",
                    "env_type": "complete",
                    "obj_force_elevation": False,
                    "obj_ext_startfolder": "temp",
                    "obj_ext_browser": "Microsoft Edge",
                    "run_as_root": True,
                    "obj_ext_cmd": "--help",
                },
            }
        )


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-opencti-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "ANY.RUN Sandbox"
    assert helper.connect_scope == "StixFile,Url"
    assert helper.log_level == "ERROR"


def _build_sandbox(settings_class=StubConnectorSettings) -> AnyRunSandbox:
    settings = settings_class()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    return AnyRunSandbox(helper, settings)


def _stub_settings_with(**anyrun_overrides):
    """A `StubConnectorSettings` class with some `anyrun` values changed."""

    class OverriddenSettings(StubConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            def with_overrides(config_dict: dict[str, Any]) -> Any:
                config_dict["anyrun"].update(anyrun_overrides)
                return handler(config_dict)

            return super()._load_config_dict(_, with_overrides)

    return OverriddenSettings


def test_anyrun_sandbox_gets_the_api_key_as_a_plain_string(
    mock_opencti_connector_helper,
):
    sandbox = _build_sandbox()

    assert sandbox._api_key == "test-anyrun-api-key"


def test_anyrun_sandbox_builds_windows_url_analysis_params(
    mock_opencti_connector_helper,
):
    sandbox = _build_sandbox()

    sandbox.load_analysis_object({"entity_type": "Url", "value": "http://example.com"})

    assert sandbox._analysis_type == "Url"
    assert sandbox._params == {
        "env_locale": "en-US",
        "opt_network_connect": True,
        "opt_network_fakenet": False,
        "opt_network_tor": True,
        "opt_network_geo": "US",
        "opt_network_mitm": False,
        "opt_network_residential_proxy": True,
        "opt_network_residential_proxy_geo": "AU",
        "opt_privacy_type": "bylink",
        "obj_ext_extension": True,
        "opt_timeout": 240,
        "env_version": "10",
        "env_bitness": 64,
        "env_type": "complete",
        "obj_url": "http://example.com",
        "obj_ext_browser": "Microsoft Edge",
    }


def test_anyrun_sandbox_builds_windows_file_analysis_params(
    mock_opencti_connector_helper, monkeypatch
):
    sandbox = _build_sandbox()
    monkeypatch.setattr(
        sandbox, "_get_file_content", lambda _: (b"content", "sample.exe")
    )

    sandbox.load_analysis_object(
        {"entity_type": "StixFile", "importFiles": [{"id": "file-id"}]}
    )

    params = sandbox._params
    assert sandbox._analysis_type == "File"
    assert params["file_content"] == b"content"
    assert params["filename"] == "sample.exe"
    assert params["obj_ext_startfolder"] == "temp"
    assert params["obj_ext_cmd"] == "--help"
    assert params["obj_force_elevation"] is False
    assert "run_as_root" not in params
    assert "obj_url" not in params


@pytest.mark.parametrize(
    "os_type, entity_type, submission_obj, expected_params, unexpected_params",
    [
        pytest.param(
            "linux",
            "File",
            (b"content", "sample.bin"),
            {
                "obj_ext_startfolder": "temp",
                "obj_ext_cmd": "--help",
                "run_as_root": True,
            },
            ["env_version", "obj_force_elevation"],
            id="linux_file",
        ),
        pytest.param(
            "linux",
            "Url",
            "http://example.com",
            {"obj_url": "http://example.com", "obj_ext_browser": "Microsoft Edge"},
            ["env_version", "run_as_root"],
            id="linux_url",
        ),
        pytest.param(
            "android",
            "File",
            (b"content", "sample.apk"),
            {"obj_ext_cmd": "--help"},
            ["env_version", "obj_ext_startfolder", "run_as_root"],
            id="android_file",
        ),
        pytest.param(
            "android",
            "Url",
            "http://example.com",
            {"obj_url": "http://example.com"},
            ["env_version", "obj_ext_cmd"],
            id="android_url",
        ),
    ],
)
def test_anyrun_sandbox_builds_params_for_other_environments(
    mock_opencti_connector_helper,
    os_type,
    entity_type,
    submission_obj,
    expected_params,
    unexpected_params,
):
    sandbox = _build_sandbox(_stub_settings_with(os_type=os_type))

    params = sandbox._build_params(submission_obj, entity_type)

    for name, value in expected_params.items():
        assert params[name] == value
    for name in unexpected_params:
        assert name not in params


def test_anyrun_sandbox_sends_no_command_when_it_is_empty(
    mock_opencti_connector_helper,
):
    sandbox = _build_sandbox(_stub_settings_with(obj_ext_cmd=""))

    params = sandbox._build_params((b"content", "sample.exe"), "File")

    assert params["obj_ext_cmd"] is None


def test_anyrun_sandbox_rejects_other_entity_types(mock_opencti_connector_helper):
    sandbox = _build_sandbox()

    with pytest.raises(ValueError, match="Wrong scope"):
        sandbox.load_analysis_object({"entity_type": "Domain-Name"})


@pytest.mark.parametrize(
    "os_type, connector_method",
    [("windows", "windows"), ("linux", "linux"), ("android", "android")],
)
def test_anyrun_sandbox_starts_the_analysis_in_the_configured_environment(
    mock_opencti_connector_helper, monkeypatch, os_type, connector_method
):
    sandbox = _build_sandbox(_stub_settings_with(os_type=os_type))
    sandbox._params = {"obj_url": "http://example.com"}
    sandbox._analysis_type = "Url"
    connector = MagicMock()
    connector.__enter__.return_value = connector
    connector.run_url_analysis.return_value = "task-uuid"
    connector.get_analysis_report.return_value = {"data": {}}
    sandbox_connector = MagicMock()
    getattr(sandbox_connector, connector_method).return_value = connector
    monkeypatch.setattr("anyrun_sandbox.SandboxConnector", sandbox_connector)
    monkeypatch.setattr("anyrun_sandbox.time.sleep", MagicMock())

    result = sandbox.process_analysis()

    assert result == {"data": {}}
    getattr(sandbox_connector, connector_method).assert_called_once_with(
        "test-anyrun-api-key",
        integration=AnyRunSandbox.VERSION,
        enable_requests=True,
    )
    connector.run_url_analysis.assert_called_once_with(obj_url="http://example.com")


def test_connector_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    helper.send_stix2_bundle = MagicMock()
    anyrun = AnyRunSandbox(helper, settings)

    connector = OpenCTI(helper, anyrun, settings)

    assert connector._helper is helper
    assert connector._settings is settings
    helper.send_stix2_bundle.assert_called_once()
