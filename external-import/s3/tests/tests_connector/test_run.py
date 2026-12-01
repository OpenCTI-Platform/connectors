import datetime
import io
import json
from typing import Any
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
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


def put_files(connector, keys, contents=None):
    """
    Serve the files of `keys` from the mocked bucket, oldest key first.

    Each file holds a malware bundle, unless `contents` (key -> bytes) gives its content.
    """
    contents = contents or {}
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
        "Body": io.BytesIO(contents.get(Key, json.dumps(malware_bundle(Key)).encode()))
    }


def client_error(code, status_code, operation="ListObjectsV2"):
    return ClientError(
        {
            "Error": {"Code": code, "Message": f"{code} message"},
            "ResponseMetadata": {"HTTPStatusCode": status_code},
        },
        operation,
    )


def sent_names(connector):
    return [
        obj["name"]
        for call in connector.helper.send_stix2_bundle.call_args_list
        for obj in json.loads(call.kwargs["bundle"])["objects"]
        if obj["type"] == "malware"
    ]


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


def test_process_returns_no_error_after_a_successful_run(connector):
    put_files(connector, ["ACI_Vuln/a.json"])

    assert connector.process() == []
    connector.helper.send_stix2_bundle.assert_called_once()
    assert deleted_keys(connector) == ["ACI_Vuln/a.json"]
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1",
        "Connector successfully processed S3 prefix 'ACI_Vuln': 1 file(s) ingested",
    )


@pytest.mark.parametrize(
    "failure, expected_code, expected_criticity",
    [
        (client_error("NoSuchBucket", 404), "api.not_found", 50),
        (client_error("InvalidAccessKeyId", 403), "api.authentication", 50),
        (client_error("AccessDenied", 403), "api.authorization", 50),
        (
            EndpointConnectionError(endpoint_url="https://s3.example.org"),
            "api.connection",
            40,
        ),
    ],
    ids=["bucket_missing", "invalid_credentials", "access_denied", "unreachable"],
)
def test_process_reports_a_listing_failure(
    connector, failure, expected_code, expected_criticity
):
    connector.s3_client.get_paginator.return_value.paginate.side_effect = failure

    errors = connector.process()

    assert len(errors) == 1
    assert errors[0]["code"] == expected_code
    assert errors[0]["criticity"] == expected_criticity
    assert errors[0]["message"].startswith(
        "Listing the files of prefix 'ACI_TI' failed: "
    )
    connector.helper.api.work.initiate_work.assert_not_called()
    connector.helper.send_stix2_bundle.assert_not_called()
    connector.s3_client.delete_object.assert_not_called()


def test_process_reports_a_download_failure_and_keeps_every_file(connector):
    put_files(connector, ["ACI_Vuln/a.json", "ACI_Vuln/b.json"])
    connector.s3_client.get_object.side_effect = EndpointConnectionError(
        endpoint_url="https://s3.example.org"
    )

    errors = connector.process()

    assert [error["code"] for error in errors] == ["api.connection"]
    connector.helper.send_stix2_bundle.assert_not_called()
    connector.s3_client.delete_object.assert_not_called()


def test_process_reports_a_delete_failure_and_closes_the_work_in_error(connector):
    put_files(connector, ["ACI_Vuln/a.json", "ACI_Vuln/b.json"])
    connector.s3_client.delete_object.side_effect = client_error("AccessDenied", 403)

    errors = connector.process()

    assert [error["code"] for error in errors] == ["api.authorization"]
    assert errors[0]["message"].startswith("Deleting file 'ACI_Vuln/a.json' failed: ")
    # The run stops at the first failure: the second file waits for the next run
    connector.helper.send_stix2_bundle.assert_called_once()
    connector.helper.api.work.to_processed.assert_called_once()
    work_id, message = connector.helper.api.work.to_processed.call_args.args
    assert work_id == "work-1"
    assert message.startswith("S3 run failed: Deleting file")
    assert connector.helper.api.work.to_processed.call_args.kwargs == {"in_error": True}


def test_process_reports_an_unexpected_error_and_closes_the_work_in_error(connector):
    put_files(connector, ["ACI_Vuln/a.json"])
    connector.helper.send_stix2_bundle.side_effect = RuntimeError("queue closed")

    errors = connector.process()

    assert errors == [
        {
            "code": "other.unknown",
            "message": "Unexpected error: queue closed",
            "criticity": 50,
        }
    ]
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1", "S3 run failed: Unexpected error: queue closed", in_error=True
    )
    connector.s3_client.delete_object.assert_not_called()


def test_process_reports_the_run_error_when_the_work_cannot_be_closed(connector):
    put_files(connector, ["ACI_Vuln/a.json"])
    connector.s3_client.delete_object.side_effect = client_error("AccessDenied", 403)
    connector.helper.api.work.to_processed.side_effect = ConnectionError("down")

    errors = connector.process()

    assert [error["code"] for error in errors] == ["api.authorization"]


@pytest.mark.parametrize(
    "content",
    [b"{not json", b'{"type": "bundle", "name": "caf\xe9"}'],
    ids=["invalid_json", "not_utf8"],
)
def test_process_reports_an_unreadable_file_and_sends_the_others(connector, content):
    put_files(
        connector, ["ACI_Vuln/a.json", "ACI_Vuln/b.json"], {"ACI_Vuln/a.json": content}
    )

    errors = connector.process()

    assert [(error["code"], error["criticity"]) for error in errors] == [
        ("data.conversion", 30)
    ]
    assert errors[0]["message"].startswith("File 'ACI_Vuln/a.json' is not valid JSON")
    assert sent_names(connector) == ["ACI_Vuln/b.json"]
    # Handled as a file with no valid STIX content, as before: deleted
    assert deleted_keys(connector) == ["ACI_Vuln/a.json", "ACI_Vuln/b.json"]
    connector.helper.api.work.to_processed.assert_called_once_with(
        "work-1",
        "Connector successfully processed S3 prefix 'ACI_Vuln': 1 file(s) ingested",
    )


@pytest.mark.parametrize(
    "bundle, expected_message",
    [
        (
            {"type": "bundle", "objects": ["malware--1"]},
            "File 'ACI_Vuln/a.json' is not a STIX bundle",
        ),
        (
            {"type": "bundle", "objects": [{"type": "malware", "name": "no id"}]},
            "File 'ACI_Vuln/a.json' could not be converted to STIX: KeyError",
        ),
    ],
    ids=["objects_not_json_objects", "object_without_id"],
)
def test_process_reports_a_file_that_cannot_be_converted_and_keeps_it(
    connector, bundle, expected_message
):
    put_files(
        connector,
        ["ACI_Vuln/a.json", "ACI_Vuln/b.json"],
        {"ACI_Vuln/a.json": json.dumps(bundle).encode()},
    )

    errors = connector.process()

    assert [(error["code"], error["criticity"]) for error in errors] == [
        ("data.conversion", 30)
    ]
    assert errors[0]["message"].startswith(expected_message)
    assert sent_names(connector) == ["ACI_Vuln/b.json"]
    # Kept in the bucket for the next run, as when it stopped the run
    assert deleted_keys(connector) == ["ACI_Vuln/b.json"]


def test_process_reports_a_file_deleted_since_it_was_listed(connector):
    put_files(connector, ["ACI_Vuln/a.json", "ACI_Vuln/b.json"])
    get_object = connector.s3_client.get_object.side_effect

    def get_object_or_missing(Bucket, Key):
        if Key == "ACI_Vuln/a.json":
            raise client_error("NoSuchKey", 404, "GetObject")
        return get_object(Bucket=Bucket, Key=Key)

    connector.s3_client.get_object.side_effect = get_object_or_missing

    errors = connector.process()

    assert [(error["code"], error["criticity"]) for error in errors] == [
        ("data.not_found", 30)
    ]
    assert errors[0]["message"].startswith("Downloading file 'ACI_Vuln/a.json' failed")
    assert sent_names(connector) == ["ACI_Vuln/b.json"]
    assert deleted_keys(connector) == ["ACI_Vuln/b.json"]


def test_process_reports_the_run_error_first_then_the_file_errors(connector):
    put_files(
        connector,
        ["ACI_Vuln/a.json", "ACI_Vuln/b.json"],
        {"ACI_Vuln/a.json": b"{not json"},
    )
    connector.s3_client.delete_object.side_effect = client_error("AccessDenied", 403)

    errors = connector.process()

    assert [error["code"] for error in errors] == [
        "api.authorization",
        "data.conversion",
    ]


def test_process_reports_only_the_errors_of_the_current_run(connector):
    put_files(
        connector,
        ["ACI_Vuln/a.json", "ACI_Vuln/b.json"],
        {"ACI_Vuln/a.json": b"{not json"},
    )
    assert [error["code"] for error in connector.process()] == ["data.conversion"]

    put_files(connector, ["ACI_Vuln/c.json"])

    assert connector.process() == []
