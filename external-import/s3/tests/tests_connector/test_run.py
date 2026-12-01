from typing import Any
from unittest.mock import MagicMock

import pytest
from s3 import S3Connector
from settings import ConnectorSettings


class RunConnectorSettings(ConnectorSettings):
    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "log_level": "error",
                    "duration_period": "PT30S",
                },
                "s3": {
                    "access_key_id": "test-access-key-id",
                    "secret_access_key": "test-secret-access-key",
                    "bucket_name": "test-bucket",
                },
            }
        )


@pytest.fixture
def connector(monkeypatch):
    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())
    monkeypatch.setattr("s3.ConnectorSettings", RunConnectorSettings)
    monkeypatch.setattr("s3.boto3.client", MagicMock())

    connector = S3Connector()
    connector.helper.force_ping = MagicMock()
    connector.helper.check_connector_buffering = MagicMock(return_value=False)
    return connector


def test_run_schedules_process_every_duration_period(connector):
    connector.helper.schedule_process = MagicMock()

    connector.run()

    connector.helper.schedule_process.assert_called_once_with(
        message_callback=connector.process, duration_period=30
    )


def test_run_schedules_the_next_run_after_a_run_that_raises(connector):
    connector.process = MagicMock(side_effect=RuntimeError("S3 is down"))

    connector.run()  # the scheduler catches the error: the connector does not stop

    connector.process.assert_called_once_with()
    connector.helper.scheduler.enter.assert_called_once_with(
        30,
        1,
        connector.helper._schedule_process,
        (connector.helper.scheduler, connector.process, 30),
    )


def test_run_runs_once_and_exits_with_run_and_terminate(connector):
    connector.helper.connect_run_and_terminate = True
    connector.process = MagicMock()

    with pytest.raises(SystemExit) as exit_info:
        connector.run()

    assert exit_info.value.code == 0
    connector.process.assert_called_once_with()
    connector.helper.force_ping.assert_called()
    connector.helper.scheduler.enter.assert_not_called()
