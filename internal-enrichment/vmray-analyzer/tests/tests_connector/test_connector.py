import json
from io import BytesIO
from typing import Any
from unittest.mock import MagicMock
from zipfile import ZipFile

import pytest
import stix2
from connector import ConnectorSettings
from connector.connector import VmrayAnalyzerConnector


def _fake_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        """Load a fake config dict instead of config.yml, .env or env vars."""

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _fake_helper() -> MagicMock:
    helper = MagicMock()
    helper.api.identity.create.return_value = {
        "standard_id": "identity--1b7e8a0c-6c55-5f4a-9e6f-0d3e7c2a4b11"
    }
    helper.api.external_reference.create.return_value = {"id": "external-ref-id"}
    helper.api.label.create.side_effect = lambda value, color: {"id": f"label-{value}"}
    helper.send_stix2_bundle.return_value = ["bundle"]
    return helper


@pytest.fixture
def mock_vmray_client(mocker):
    client = MagicMock()
    mocker.patch("connector.connector.VMRayRESTAPI", return_value=client)
    return client


@pytest.fixture
def connector(mock_vmray_client):
    settings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080/", "token": "test-token"},
            "vmray_analyzer": {"api_key": "test-api-key"},
        }
    )
    return VmrayAnalyzerConnector(config=settings, helper=_fake_helper())


def _observable(marking: str | None = None) -> dict:
    return {
        "id": "observable-id",
        "standard_id": "artifact--0a8e9c4e-5d27-5d6a-9f0f-8f8c2a6e3b11",
        "entity_type": "Artifact",
        "importFiles": [{"name": "sample.exe", "id": "import/sample.exe"}],
        "objectMarking": (
            [{"definition_type": "TLP", "definition": marking}] if marking else []
        ),
    }


def _analysis_archive() -> bytes:
    stix_objects = {
        "0": {"type": "url", "value": "http://malicious.example.com/payload"},
        "1": {"type": "domain-name", "value": "malicious.example.com"},
        "2": {"type": "ipv4-addr", "value": "8.8.8.8"},
        "3": {"type": "ipv4-addr", "value": "192.168.1.1"},
        "4": {"type": "file"},
    }
    buffer = BytesIO()
    with ZipFile(buffer, "w") as archive:
        archive.writestr("report/report.pdf", b"%PDF-1.4")
        archive.writestr("malware_configurations/", b"")
        archive.writestr(
            "malware_configurations/config_1.json", json.dumps({"c2": "1.2.3.4"})
        )
        archive.writestr("report/behavior.json", json.dumps({"behaviors": []}))
        archive.writestr(
            "report/artifacts/stix-1.json",
            json.dumps({"objects": [{"objects": stix_objects}]}),
        )
        archive.writestr(
            "report/artifacts/stix-2.json", json.dumps({"objects": [{"objects": {}}]})
        )
    return buffer.getvalue()


def test_connector_should_read_typed_settings(mocker):
    # Given: Settings with every VMRay value set
    vmray_api = mocker.patch("connector.connector.VMRayRESTAPI")
    settings = _fake_settings(
        {
            "opencti": {"url": "http://localhost:8080/", "token": "test-token"},
            "connector": {"max_tlp": "TLP:RED"},
            "vmray_analyzer": {
                "server": "https://eu.cloud.vmray.com",
                "api_key": "test-api-key",
                "shareable": True,
                "reanalyze": False,
                "default_color": "#000000",
                "classifications_color": "#111111",
                "threat_names_color": "#222222",
                "default_tlp": "green",
            },
        }
    )
    helper = _fake_helper()

    # When: We instantiate the connector
    connector = VmrayAnalyzerConnector(config=settings, helper=helper)

    # Then: The connector reads the values from the settings
    vmray_api.assert_called_once_with(
        server="https://eu.cloud.vmray.com", api_key="test-api-key"
    )
    assert connector.config is settings
    assert connector.helper is helper
    assert connector.identity == "identity--1b7e8a0c-6c55-5f4a-9e6f-0d3e7c2a4b11"
    assert connector.octi_api_url == "http://localhost:8080"
    assert connector.shareable is True
    assert connector.reanalyze is False
    assert connector.default_tlp == stix2.TLP_GREEN
    assert connector.max_tlp == "TLP:RED"
    assert connector.classifications_color == "#111111"
    assert connector.theat_names_color == "#222222"
    helper.api.label.create.assert_called_once_with(value="dynamic", color="#000000")


def test_connector_should_apply_settings_defaults(connector):
    # Given/When: A connector built from the required values only
    # Then: The defaults of the settings apply
    assert connector.shareable is False
    assert connector.reanalyze is True
    assert connector.default_tlp == stix2.TLP_WHITE
    assert connector.max_tlp == "TLP:AMBER"


def test_process_message_should_refuse_marking_above_max_tlp(connector, mocker):
    # Given: An artifact marked above CONNECTOR_MAX_TLP (amber)
    process = mocker.patch.object(connector, "_process_observable")

    # When/Then: The message is refused and nothing is sent to VMRay
    with pytest.raises(ValueError, match="greater than MAX TLP"):
        connector._process_message({"enrichment_entity": _observable("TLP:RED")})
    process.assert_not_called()


def test_process_message_should_process_marking_below_max_tlp(connector, mocker):
    # Given: An artifact marked below CONNECTOR_MAX_TLP
    process = mocker.patch.object(connector, "_process_observable", return_value="ok")
    observable = _observable("TLP:GREEN")

    # When: The message is processed
    result = connector._process_message({"enrichment_entity": observable})

    # Then: The observable is processed
    assert result == "ok"
    process.assert_called_once_with(observable)


def test_process_observable_should_refuse_unsupported_entity(connector):
    # Given/When/Then: An unsupported entity type is refused
    with pytest.raises(ValueError, match="not a supported entity type"):
        connector._process_observable({"entity_type": "IPv4-Addr"})


def test_process_observable_should_submit_and_enrich(connector, mock_vmray_client):
    # Given: VMRay answers a new submission
    connector.helper.api.fetch_opencti_file.return_value = b"sample content"
    mock_vmray_client.call.side_effect = [
        {"submissions": [{"submission_id": 10}], "samples": [{"sample_id": 20}]},
        {"submission_finished": True},
        {
            "sample_webif_url": "https://us.cloud.vmray.com/samples/20",
            "sample_classifications": ["Trojan"],
            "sample_threat_names": ["Emotet"],
            "sample_score": 90,
        },
        [{"analysis_id": 30}],
    ]
    process_analyses = MagicMock(return_value="done")
    connector._process_analyses = process_analyses
    observable = _observable()

    # When: The observable is processed
    result = connector._process_observable(observable)

    # Then: The sample is submitted and the observable enriched
    assert result == "done"
    submit_call = mock_vmray_client.call.call_args_list[0]
    assert submit_call.args[:2] == ("POST", "/rest/sample/submit")
    assert submit_call.args[2]["shareable"] is False
    assert submit_call.args[2]["reanalyze"] is True
    connector.helper.api.fetch_opencti_file.assert_called_once_with(
        "http://localhost:8080/storage/get/import/sample.exe", True
    )
    assert connector.helper.api.stix_cyber_observable.add_label.call_count == 2
    connector.helper.api.stix_cyber_observable.update_field.assert_called_once_with(
        id="observable-id", input={"key": "x_opencti_score", "value": "90"}
    )
    process_analyses.assert_called_once_with(observable, [30])


def test_process_observable_should_reuse_existing_submission(
    connector, mock_vmray_client, mocker
):
    # Given: Reanalyze disabled and an existing finished submission in VMRay
    mocker.patch("connector.connector.time.sleep")
    connector.reanalyze = False
    connector.helper.api.fetch_opencti_file.return_value = b"sample content"
    mock_vmray_client.call.side_effect = [
        [{"sample_id": 20}],
        [
            {"submission_has_errors": True, "submission_id": 9},
            {
                "submission_has_errors": False,
                "submission_finished": False,
                "submission_id": 10,
            },
        ],
        {"submission_finished": False},
        {"submission_finished": True},
        {
            "sample_webif_url": "https://us.cloud.vmray.com/samples/20",
            "sample_classifications": [],
            "sample_threat_names": [],
            "sample_score": 0,
        },
        [],
    ]
    connector._process_analyses = MagicMock(return_value="Nothing to attach")

    # When: The observable is processed
    result = connector._process_observable(_observable())

    # Then: The existing submission is reused, nothing is submitted
    assert result == "Nothing to attach"
    called_paths = [call.args[1] for call in mock_vmray_client.call.call_args_list]
    assert "/rest/sample/submit" not in called_paths
    assert "/rest/submission/10" in called_paths


def test_process_analyses_should_build_bundle(connector, mock_vmray_client):
    # Given: A VMRay analysis archive
    connector.external_reference = {"id": "external-ref-id"}
    archive = MagicMock()
    archive.read.return_value = _analysis_archive()
    mock_vmray_client.call.return_value = archive

    # When: The analyses are processed
    result = connector._process_analyses(_observable(), [30])

    # Then: Files are attached and a bundle is sent without the private IP
    assert result == "Sent 1 stix bundle(s) for worker import"
    file_names = [
        call.kwargs["file_name"]
        for call in connector.helper.api.external_reference.add_file.call_args_list
    ]
    assert file_names == [
        "30-full-analysis.zip",
        "30-report.pdf",
        "30-behavior.json",
        "30-stix-1.json",
    ]
    bundle_objects = connector.helper.stix2_create_bundle.call_args.args[0]
    types = sorted(stix_object["type"] for stix_object in bundle_objects)
    assert types == [
        "domain-name",
        "ipv4-addr",
        "note",
        "relationship",
        "relationship",
        "relationship",
        "url",
    ]


def test_process_analyses_should_return_nothing_to_attach(connector, mock_vmray_client):
    # Given: No analysis
    # When: The analyses are processed
    result = connector._process_analyses(_observable(), [])

    # Then: Nothing is sent
    assert result == "Nothing to attach"
    connector.helper.send_stix2_bundle.assert_not_called()


def test_get_sha256(connector):
    assert (
        connector._get_sha256(b"abc")
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_start_should_listen(connector):
    connector.start()
    connector.helper.listen.assert_called_once_with(
        message_callback=connector._process_message
    )
