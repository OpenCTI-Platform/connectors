from datetime import timedelta
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from cisco_sma import Cisco_SMA
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


class StubConnectorSettings(ConnectorSettings):
    """Valid settings with realistic values, without environment or file."""

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "CISCO-SMA",
                    "scope": "Cisco sma",
                    "log_level": "error",
                    "duration_period": "PT24H",
                },
                "cisco_sma": {
                    "api_key": "test-api-key",
                    "url": "https://panacea.threatgrid.eu/api/v3/feeds/",
                    "ioc_score": 70,
                    "marking": "TLP:GREEN",
                    "autorun_registry": False,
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
                    "ransomware_dns": True,
                    "rat_dns": True,
                    "scheduled_tasks": False,
                    "sinkholed_ip_dns": True,
                    "stolen_cert_dns": True,
                },
            }
        )


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


def test_connector_settings_is_instantiated():
    settings = StubConnectorSettings()

    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    settings = StubConnectorSettings()

    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "CISCO-SMA"
    assert helper.connect_scope == "Cisco sma"
    assert helper.log_level == "ERROR"


def test_connector_is_instantiated(mock_opencti_connector_helper, monkeypatch):
    monkeypatch.setattr("cisco_sma.ConnectorSettings", StubConnectorSettings)

    connector = Cisco_SMA()

    assert isinstance(connector.config, StubConnectorSettings)
    assert isinstance(connector.helper, OpenCTIConnectorHelper)
    assert connector.helper.connect_id == "connector-id"
    # The secret is unwrapped where it leaves the settings.
    assert connector.cisco_sma_api_key == "test-api-key"
    assert connector.cisco_sma_url == "https://panacea.threatgrid.eu/api/v3/feeds/"
    assert connector.ioc_score == 70
    assert connector.cisco_sma_marking == "TLP:GREEN"
    assert connector.cisco_sma_banking_dns is True
    assert connector.cisco_sma_scheduled_tasks is False
    assert connector.config.connector.duration_period == timedelta(hours=24)


def test_run_sleeps_for_the_fractional_duration_period(
    mock_opencti_connector_helper, monkeypatch
):
    monkeypatch.setattr("cisco_sma.ConnectorSettings", StubConnectorSettings)
    connector = Cisco_SMA()
    connector.helper.get_run_and_terminate = MagicMock(return_value=False)
    connector.set_marking = MagicMock()
    connector.process_data = MagicMock()
    connector.config = SimpleNamespace(
        connector=SimpleNamespace(duration_period=timedelta(seconds=0.5))
    )
    sleep = MagicMock(side_effect=StopIteration)
    monkeypatch.setattr("cisco_sma.time.sleep", sleep)

    with pytest.raises(StopIteration):
        connector.run()

    sleep.assert_called_once_with(0.5)
