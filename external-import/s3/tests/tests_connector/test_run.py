import datetime
import io
import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from connectors_sdk import (
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiNotFoundError,
)
from pycti.connector.opencti_callback_executor import CallbackExecutor, ErrorCollector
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
    connector.helper.set_state(None)
    connector.helper.force_ping = MagicMock()
    connector.helper.check_connector_buffering = MagicMock(return_value=False)
    connector.helper.send_stix2_bundle = MagicMock()
    connector.helper.api.work.initiate_work.return_value = "work-1"
    return connector


def malware_bundle(name):
    return {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000001",
        "objects": [
            {
                "type": "malware",
                "spec_version": "2.1",
                "id": "malware--00000000-0000-4000-8000-000000000002",
                "created": "2026-10-01T00:00:00.000Z",
                "modified": "2026-10-01T00:00:00.000Z",
                "name": name,
                "is_family": False,
            }
        ],
    }


def put_files(connector, keys):
    """Serve one malware bundle per key from the mocked bucket, oldest key first."""
    start = datetime.datetime(2026, 10, 1, tzinfo=datetime.timezone.utc)
    connector.s3_client.get_paginator.return_value.paginate.side_effect = (
        lambda Bucket, Prefix: [
            {
                "Contents": [
                    {"Key": key, "LastModified": start + datetime.timedelta(minutes=i)}
                    for i, key in enumerate(keys)
                    if key.startswith(Prefix)
                ]
            }
        ]
    )
    connector.s3_client.get_object.side_effect = lambda Bucket, Key: {
        "Body": io.BytesIO(json.dumps(malware_bundle(Key)).encode())
    }


def client_error(code, status_code):
    return ClientError(
        {
            "Error": {"Code": code, "Message": f"{code} message"},
            "ResponseMetadata": {"HTTPStatusCode": status_code},
        },
        "ListObjectsV2",
    )


def deleted_keys(connector):
    return [
        call.kwargs["Key"] for call in connector.s3_client.delete_object.call_args_list
    ]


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


def test_process_succeeds_without_error(connector):
    put_files(connector, ["ACI_Vuln/a.json"])

    connector.process()

    connector.helper.send_stix2_bundle.assert_called_once()
    assert deleted_keys(connector) == ["ACI_Vuln/a.json"]
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1",
        "Connector successfully processed S3 prefix 'ACI_Vuln': 1 file(s) ingested",
    )


@pytest.mark.parametrize(
    "failure, expected_error",
    [
        (client_error("NoSuchBucket", 404), ProviderApiNotFoundError),
        (client_error("InvalidAccessKeyId", 403), ProviderApiAuthenticationError),
        (client_error("AccessDenied", 403), ProviderApiAuthorizationError),
        (
            EndpointConnectionError(endpoint_url="https://s3.example.org"),
            ProviderApiConnectionError,
        ),
    ],
    ids=["bucket_missing", "invalid_credentials", "access_denied", "unreachable"],
)
def test_process_raises_a_listing_failure(connector, failure, expected_error):
    connector.s3_client.get_paginator.return_value.paginate.side_effect = failure

    with pytest.raises(
        expected_error, match="^Listing the files of prefix 'ACI_TI' failed: "
    ):
        connector.process()

    connector.helper.api.work.initiate_work.assert_not_called()
    connector.helper.send_stix2_bundle.assert_not_called()
    connector.s3_client.delete_object.assert_not_called()


def test_process_raises_a_download_failure_and_keeps_every_file(connector):
    put_files(connector, ["ACI_Vuln/a.json", "ACI_Vuln/b.json"])
    connector.s3_client.get_object.side_effect = EndpointConnectionError(
        endpoint_url="https://s3.example.org"
    )

    with pytest.raises(ProviderApiConnectionError):
        connector.process()

    connector.helper.send_stix2_bundle.assert_not_called()
    connector.s3_client.delete_object.assert_not_called()


def test_process_raises_a_delete_failure_and_closes_the_work_in_error(connector):
    put_files(connector, ["ACI_Vuln/a.json", "ACI_Vuln/b.json"])
    connector.s3_client.delete_object.side_effect = client_error("AccessDenied", 403)

    with pytest.raises(
        ProviderApiAuthorizationError, match="^Deleting file 'ACI_Vuln/a.json' failed: "
    ):
        connector.process()

    # The run stops at the first failure: the second file waits for the next run
    connector.helper.send_stix2_bundle.assert_called_once()
    connector.helper.api.work.to_processed.assert_called_once()
    work_id, message = connector.helper.api.work.to_processed.call_args.args
    assert work_id == "work-1"
    assert message.startswith("S3 run failed: Deleting file")
    assert connector.helper.api.work.to_processed.call_args.kwargs == {"in_error": True}


def test_process_raises_an_unexpected_error_and_closes_the_work_in_error(connector):
    put_files(connector, ["ACI_Vuln/a.json"])
    connector.helper.send_stix2_bundle.side_effect = RuntimeError("queue closed")

    with pytest.raises(RuntimeError, match="queue closed"):
        connector.process()

    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1", "S3 run failed: queue closed", in_error=True
    )
    connector.s3_client.delete_object.assert_not_called()


def test_process_raises_the_run_error_when_the_work_cannot_be_closed(connector):
    put_files(connector, ["ACI_Vuln/a.json"])
    connector.s3_client.delete_object.side_effect = client_error("AccessDenied", 403)
    connector.helper.api.work.to_processed.side_effect = ConnectionError("down")

    with pytest.raises(ProviderApiAuthorizationError):
        connector.process()


class ListErrorCollector(ErrorCollector):
    def __init__(self):
        self.errors = []

    def add_errors(self, errors):
        self.errors.extend(errors)

    def reset(self):
        self.errors = []


def test_pycti_reports_the_raised_error_with_its_code_and_criticity(connector):
    """The scheduler of pycti runs `process` through this executor."""
    connector.s3_client.get_paginator.return_value.paginate.side_effect = client_error(
        "NoSuchBucket", 404
    )
    collector = ListErrorCollector()

    result = CallbackExecutor(collector, MagicMock(), MagicMock()).execute(
        connector.process
    )
    # pycti returns a bool up to 7.261207.0 and a CallbackResult afterwards
    succeeded = getattr(result, "succeeded", result)

    assert succeeded is False
    assert [(error.code, error.criticity) for error in collector.errors] == [
        ("api.not_found", 50)
    ]
    assert collector.errors[0].message.startswith(
        "ProviderApiNotFoundError: Listing the files of prefix 'ACI_TI' failed: "
    )
