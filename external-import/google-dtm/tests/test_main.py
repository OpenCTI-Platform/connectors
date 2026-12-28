from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from src.google_dtm_connector.connector import GoogleDTMConnector
from src.google_dtm_connector.settings import ConnectorSettings


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock all heavy dependencies of OpenCTIConnectorHelper, typically API calls to OpenCTI."""

    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


class StubConnectorSettings(ConnectorSettings):
    """
    Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
    It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
    """

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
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
                "google_dtm": {
                    "api_key": "test-api-key",
                    "tlp": "clear",
                    "import_start_date": "P10D",
                    "alert_type": "Email,Message",
                    "alert_severity": "high,medium",
                },
            }
        )


def test_connector_settings_is_instantiated():
    """
    Test that the implementation of `BaseConnectorSettings` (from `connectors-sdk`) can be instantiated successfully:
        - the implemented class MUST have a method `to_helper_config` (inherited from `BaseConnectorSettings`)
        - the method `to_helper_config` MUST return a dict (as in base class)
    """
    settings = StubConnectorSettings()

    assert isinstance(settings, ConnectorSettings)
    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    """
    Test that `OpenCTIConnectorHelper` (from `pycti`) can be instantiated successfully:
        - the value of `settings.to_helper_config` MUST be the expected dict for `OpenCTIConnectorHelper`
        - the helper MUST be able to get its instance's attributes from the config dict

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    """
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "Test Connector"
    assert helper.connect_scope == "test,connector"
    assert helper.log_level == "ERROR"
    assert helper.connect_duration_period == "PT5M"


def test_connector_is_instantiated(mock_opencti_connector_helper):
    """
    Test that the connector's main class can be instantiated successfully:
        - the connector's main class MUST be able to access env/config vars through `self.config`
        - the connector's main class MUST be able to access `pycti` API through `self.helper`

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    """
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    connector = GoogleDTMConnector(config=settings, helper=helper)

    assert connector.config == settings
    assert connector.helper == helper


@pytest.mark.parametrize(
    "monitor_ids, alerts, monitor_ids_changed, expect_warning",
    [
        (["monitorA"], [], True, True),
        (["monitorA"], [], False, False),
        (
            ["monitorA"],
            [{"id": "1", "updated_at": "2026-01-01T00:00:00Z"}],
            True,
            False,
        ),
        ([], [], True, False),
    ],
)
def test_collect_intelligence_warns_when_monitor_filter_matches_nothing(
    mock_opencti_connector_helper,
    monitor_ids,
    alerts,
    monitor_ids_changed,
    expect_warning,
):
    settings = StubConnectorSettings()
    connector = GoogleDTMConnector(
        config=settings,
        helper=OpenCTIConnectorHelper(config=settings.to_helper_config()),
    )
    connector.helper = MagicMock()
    connector.config = SimpleNamespace(
        google_dtm=SimpleNamespace(
            alert_severity=[], alert_type=[], monitor_ids=monitor_ids
        )
    )
    connector.client = MagicMock()
    connector.client.get_dtm_alerts.return_value = alerts
    connector.converter_to_stix = MagicMock()
    connector.converter_to_stix.create_incident.return_value = []

    connector._collect_intelligence(
        "2026-01-01T00:00:00Z", monitor_ids_changed=monitor_ids_changed
    )

    assert connector.helper.connector_logger.warning.called is expect_warning


@pytest.mark.parametrize(
    "state, configured, expect_changed",
    [
        (None, ["b", "a"], True),
        ({"last_alert_date": "x", "monitor_ids": ["a", "b"]}, ["b", "a"], False),
        ({"last_alert_date": "x", "monitor_ids": ["a"]}, ["a", "b"], True),
        ({"last_alert_date": "x"}, ["a"], True),
        ({"last_alert_date": "x"}, [], False),
    ],
)
def test_process_message_tracks_monitor_ids_in_state(
    mock_opencti_connector_helper, state, configured, expect_changed
):
    settings = StubConnectorSettings()
    connector = GoogleDTMConnector(
        config=settings,
        helper=OpenCTIConnectorHelper(config=settings.to_helper_config()),
    )
    connector.helper = MagicMock()
    connector.helper.get_state.return_value = state
    connector.config = SimpleNamespace(
        google_dtm=SimpleNamespace(
            import_start_date=timedelta(days=1), monitor_ids=configured
        )
    )
    connector._collect_intelligence = MagicMock(return_value=([], None))

    connector.process_message()

    assert (
        connector._collect_intelligence.call_args.kwargs["monitor_ids_changed"]
        is expect_changed
    )
    assert connector.helper.set_state.call_args.args[0]["monitor_ids"] == sorted(
        configured
    )
