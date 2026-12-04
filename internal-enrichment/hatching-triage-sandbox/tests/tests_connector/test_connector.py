import hashlib
import json
from unittest.mock import MagicMock, patch

import pytest
import requests
from connector.connector import HatchingTriageSandboxConnector, TriageClient
from connectors_sdk.models.enums import TLPLevel
from pycti import StixCoreRelationship
from requests import RequestException
from triage.client import ServerError


@pytest.fixture
def connector(mock_opencti_connector_helper):
    config = MagicMock()
    config.opencti.url = "http://localhost:8080"
    config.hatching_triage_sandbox.base_url = "https://tria.ge/api"
    config.hatching_triage_sandbox.token.get_secret_value.return_value = "fake-token"
    config.hatching_triage_sandbox.use_existing_analysis = True
    config.hatching_triage_sandbox.family_color = "#0059f7"
    config.hatching_triage_sandbox.botnet_color = "#f79e00"
    config.hatching_triage_sandbox.campaign_color = "#7a01e5"
    config.hatching_triage_sandbox.tag_color = "#54483b"
    config.hatching_triage_sandbox.max_attempts = 3
    config.connector.max_tlp = TLPLevel.AMBER

    helper = MagicMock()
    helper.api.identity.create.return_value = {"standard_id": "identity--fake"}

    with patch("connector.connector.TriageClient"):
        instance = HatchingTriageSandboxConnector(config, helper)

    return instance


class TestSearchForAnalysis:
    def test_returns_sample_id_when_reported(self, connector):
        """Should return sample_id when an existing reported analysis is found."""
        connector.triage_client.search.return_value = iter(
            [{"id": "sample-123", "status": "reported"}]
        )

        result = connector._search_for_analysis("url:https://example.com")

        assert result == "sample-123"
        connector.helper.connector_logger.info.assert_called()

    def test_returns_none_when_no_results(self, connector):
        """Should return None when no existing analysis is found."""
        connector.triage_client.search.return_value = iter([])

        result = connector._search_for_analysis("url:https://example.com")

        assert result is None

    def test_returns_none_on_server_error(self, connector):
        """Should return None and log a warning when a ServerError occurs (e.g. 504 timeout)."""
        import json

        mock_response = MagicMock()
        mock_response.status_code = 504
        mock_response.json.side_effect = json.JSONDecodeError("Expecting value", "", 0)

        http_error = MagicMock()
        http_error.response = mock_response

        connector.triage_client.search.return_value = _raise_server_error(http_error)

        result = connector._search_for_analysis("url:https://example.com")

        assert result is None
        connector.helper.connector_logger.warning.assert_called_once()

    def test_returns_none_when_use_existing_analysis_disabled(self, connector):
        """Should return None without searching when use_existing_analysis is False."""
        connector.use_existing_analysis = False

        result = connector._search_for_analysis("url:https://example.com")

        assert result is None
        connector.triage_client.search.assert_not_called()


class TestProcessMessage:
    def test_processes_stix_file_like_an_artifact(self, connector):
        observable = {
            "entity_type": "StixFile",
            "observable_value": "malware.exe",
            "objectMarking": [],
        }
        data = {"enrichment_entity": observable, "stix_objects": []}
        connector._process_observable = MagicMock(return_value="enriched")

        result = connector._process_message(data)

        assert result == "enriched"
        connector._process_observable.assert_called_once_with(observable, "stixfile")

    def test_stixfile_attachments_are_not_fetched_or_submitted(self, connector):
        observable = {
            "entity_type": "StixFile",
            "observable_value": "malware.exe",
            "importFiles": [{"id": "file-id", "name": "malware.exe"}],
            "hashes": [{"algorithm": "SHA-256", "hash": "file-hash"}],
        }
        connector._search_for_analysis = MagicMock(return_value=None)
        connector._submit_sample = MagicMock()

        result = connector._process_file(observable, "stixfile")

        assert result == "No existing Hatching Triage analysis found for malware.exe"
        connector.helper.api.fetch_opencti_file.assert_not_called()
        connector._submit_sample.assert_not_called()
        connector.triage_client.overview_report.assert_not_called()
        connector._search_for_analysis.assert_called_once_with("sha256:file-hash")

    def test_fails_for_stixfile_when_existing_analysis_is_disabled(self, connector):
        connector.use_existing_analysis = False
        observable = {
            "entity_type": "StixFile",
            "observable_value": "file-hash",
            "hashes": [{"algorithm": "SHA-256", "hash": "file-hash"}],
        }
        connector._submit_sample = MagicMock()

        with pytest.raises(ValueError, match="enable use_existing_analysis"):
            connector._process_file(observable, "stixfile")

        connector.helper.api.fetch_opencti_file.assert_not_called()
        connector._submit_sample.assert_not_called()
        connector.triage_client.search.assert_not_called()

    def test_submits_artifact_when_no_existing_analysis_matches(self, connector):
        observable = {
            "entity_type": "Artifact",
            "observable_value": "malware.exe",
            "importFiles": [{"id": "file-id", "name": "malware.exe"}],
        }
        connector.helper.api.fetch_opencti_file.return_value = b"file-content"
        connector._get_sha256 = MagicMock(return_value="file-hash")
        connector._search_for_analysis = MagicMock(return_value=None)
        connector._submit_sample = MagicMock(return_value="sample-123")
        connector.triage_client.overview_report.return_value = {}
        connector._process_overview_report = MagicMock(return_value="enriched")

        result = connector._process_file(observable, "artifact")

        assert result == "enriched"
        connector.helper.api.fetch_opencti_file.assert_called_once_with(
            "http://localhost:8080/storage/get/file-id", True
        )
        connector._submit_sample.assert_called_once_with(
            file_name="malware.exe", file_content=b"file-content"
        )

    def test_reuses_analysis_for_hash_only_stix_file(self, connector):
        observable = {
            "entity_type": "StixFile",
            "observable_value": "file-hash",
            "hashes": [{"algorithm": "SHA-256", "hash": "file-hash"}],
        }
        connector._search_for_analysis = MagicMock(return_value="sample-123")
        connector.triage_client.overview_report.return_value = {}
        connector._process_overview_report = MagicMock(return_value="enriched")

        result = connector._process_file(observable, "stixfile")

        assert result == "enriched"
        connector._search_for_analysis.assert_called_once_with("sha256:file-hash")
        connector._process_overview_report.assert_called_once_with(
            observable, {}, "sample-123", "stixfile"
        )

    def test_raises_for_artifact_without_files(self, connector):
        observable = {
            "entity_type": "Artifact",
            "observable_value": "example.bin",
            "objectMarking": [],
        }

        with pytest.raises(ValueError, match="No files found"):
            connector._process_file(observable, "artifact")

        connector.triage_client.overview_report.assert_not_called()

    @pytest.mark.parametrize(
        "algorithm, expected_query",
        [
            ("SHA-256", "sha256:file-hash"),
            ("SHA-1", "sha1:file-hash"),
            ("MD5", "md5:file-hash"),
            ("SHA-512", "sha512:file-hash"),
        ],
    )
    def test_reuses_analysis_for_hash_only_stix_file_with_supported_hashes(
        self, connector, algorithm, expected_query
    ):
        observable = {
            "entity_type": "StixFile",
            "observable_value": "file-hash",
            "hashes": [{"algorithm": algorithm, "hash": "file-hash"}],
        }
        connector._search_for_analysis = MagicMock(return_value="sample-123")
        connector.triage_client.overview_report.return_value = {}
        connector._process_overview_report = MagicMock(return_value="enriched")

        result = connector._process_file(observable, "stixfile")

        assert result == "enriched"
        connector._search_for_analysis.assert_called_once_with(expected_query)
        connector._process_overview_report.assert_called_once_with(
            observable, {}, "sample-123", "stixfile"
        )

    def test_reuses_analysis_for_hash_only_stix_file_with_multiple_hashes(
        self, connector
    ):
        observable = {
            "entity_type": "StixFile",
            "observable_value": "file-hash",
            "hashes": [
                {"algorithm": "SHA-256", "hash": "wrong-hash"},
                {"algorithm": "SHA-1", "hash": "file-hash"},
                {"algorithm": "MD5", "hash": "other-wrong-hash"},
            ],
        }
        connector._search_for_analysis = MagicMock(side_effect=[None, "sample-123"])
        connector.triage_client.overview_report.return_value = {}
        connector._process_overview_report = MagicMock(return_value="enriched")

        result = connector._process_file(observable, "stixfile")

        assert result == "enriched"
        assert connector._search_for_analysis.call_count == 2
        connector._search_for_analysis.assert_any_call("sha256:wrong-hash")
        connector._search_for_analysis.assert_any_call("sha1:file-hash")
        connector._process_overview_report.assert_called_once_with(
            observable, {}, "sample-123", "stixfile"
        )


class TestProcessOverviewReportTtps:
    """Observable -> Attack-Pattern relationships built from Triage signatures."""

    @pytest.mark.parametrize(
        "entity_type,standard_id,expected_type",
        [
            (
                "artifact",
                "artifact--1f8c3b2e-3c9a-4c55-9f53-6b1f1a2d4e01",
                "uses",
            ),
            (
                "stixfile",
                "file--1f8c3b2e-3c9a-4c55-9f53-6b1f1a2d4e02",
                "uses",
            ),
            (
                "url",
                "url--1f8c3b2e-3c9a-4c55-9f53-6b1f1a2d4e03",
                "related-to",
            ),
        ],
    )
    def test_ttp_relationship_type_matches_observable_type(
        self, connector, entity_type, standard_id, expected_type
    ):
        """The relationship type sent is the one its deterministic id uses."""
        observable = {"id": "observable-id", "standard_id": standard_id}
        overview_dict = {
            "analysis": {},
            "signatures": [{"name": "Input Capture", "ttp": ["T1056"]}],
        }
        connector.identity = "identity--7b8c3a1e-2d4f-4e6a-9b1c-3d5e7f9a1b2c"
        connector._send_bundle = MagicMock(return_value="sent")

        result = connector._process_overview_report(
            observable, overview_dict, "sample-123", entity_type
        )

        assert result == "sent"
        bundle_objects = connector._send_bundle.call_args.args[0]
        relationships = [o for o in bundle_objects if o.type == "relationship"]
        assert len(relationships) == 1
        relationship = relationships[0]
        assert relationship.relationship_type == expected_type
        assert relationship.source_ref == standard_id
        assert relationship.target_ref.startswith("attack-pattern--")
        assert relationship.id == StixCoreRelationship.generate_id(
            expected_type, standard_id, relationship.target_ref
        )


def _raise_server_error(http_error):
    """Generator that raises a ServerError when iterated."""
    raise ServerError(http_error)
    yield  # noqa: unreachable - makes this a generator


class TestBuildReportUrl:
    @pytest.mark.parametrize(
        "base_url, expected",
        [
            ("https://tria.ge/api", "https://tria.ge/sample-123/"),
            ("https://tria.ge/api/", "https://tria.ge/sample-123/"),
            ("https://private.tria.ge/api", "https://private.tria.ge/sample-123/"),
            (
                "https://sandbox.recordedfuture.com/api",
                "https://sandbox.recordedfuture.com/sample-123/",
            ),
            (
                "https://us-sandbox.recordedfuture.com/api",
                "https://us-sandbox.recordedfuture.com/sample-123/",
            ),
            (
                "https://user:secret@private.tria.ge/api",
                "https://private.tria.ge/sample-123/",
            ),
            ("https://triage.local:8443/api", "https://triage.local:8443/sample-123/"),
            (
                "https://[2001:db8::1]:8443/api",
                "https://[2001:db8::1]:8443/sample-123/",
            ),
        ],
    )
    def test_report_url_uses_the_configured_host(self, connector, base_url, expected):
        """The analysis link should point to the host of the configured API base URL."""
        connector.base_url = base_url

        assert connector._build_report_url("sample-123") == expected


def _server_error(status_code):
    http_error = MagicMock()
    http_error.response.status_code = status_code
    http_error.response.json.return_value = {}
    return ServerError(http_error)


def _html_response(status_code):
    response = requests.Response()
    response.status_code = status_code
    response._content = b"<html><h1>Bad Gateway</h1></html>"
    return response


def _http_error(status_code):
    return requests.HTTPError(response=_html_response(status_code))


@patch("connector.connector.time.sleep")
class TestRetries:
    def test_overview_report_retries_on_server_error(self, mock_sleep, connector):
        connector.triage_client.overview_report.side_effect = [
            _server_error(502),
            {"analysis": {}},
        ]

        result = connector._get_overview_report("sample-123")

        assert result == {"analysis": {}}
        assert connector.triage_client.overview_report.call_count == 2
        mock_sleep.assert_called_once()

    def test_overview_report_raises_after_max_attempts(self, mock_sleep, connector):
        connector.triage_client.overview_report.side_effect = _server_error(502)

        with pytest.raises(ServerError):
            connector._get_overview_report("sample-123")

        assert connector.triage_client.overview_report.call_count == 3

    def test_overview_report_does_not_retry_client_error(self, mock_sleep, connector):
        connector.triage_client.overview_report.side_effect = _server_error(404)

        with pytest.raises(ServerError):
            connector._get_overview_report("sample-123")

        assert connector.triage_client.overview_report.call_count == 1
        mock_sleep.assert_not_called()

    def test_overview_report_retries_on_html_bad_gateway(self, mock_sleep, connector):
        response = requests.Response()
        response.status_code = 502
        response._content = b"<html><body><h1>502 Bad Gateway</h1></body></html>"
        calls = iter([requests.HTTPError(response=response), None])

        def overview_report(_sample_id):
            http_error = next(calls)
            if http_error is None:
                return {"analysis": {}}
            raise ServerError(http_error)

        connector.triage_client.overview_report.side_effect = overview_report

        result = connector._get_overview_report("sample-123")

        assert result == {"analysis": {}}
        mock_sleep.assert_called_once()

    def test_overview_report_retries_on_connection_error(self, mock_sleep, connector):
        connector.triage_client.overview_report.side_effect = [
            requests.ConnectionError("connection dropped"),
            {"analysis": {}},
        ]

        result = connector._get_overview_report("sample-123")

        assert result == {"analysis": {}}
        assert connector.triage_client.overview_report.call_count == 2

    def test_task_file_retries_until_available(self, mock_sleep, connector):
        connector.triage_client.sample_task_file.side_effect = [
            b'{"error":"NOT_AVAILABLE"}',
            b'{"error":"NOT_AVAILABLE"}',
            b"file-content",
        ]

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result == b"file-content"
        assert connector.triage_client.sample_task_file.call_count == 3

    def test_task_file_returns_none_after_max_attempts(self, mock_sleep, connector):
        connector.triage_client.sample_task_file.return_value = (
            b'{"error":"NOT_AVAILABLE"}'
        )

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result is None
        assert connector.triage_client.sample_task_file.call_count == 3
        assert mock_sleep.call_count == 2

    @pytest.mark.parametrize(
        "error_body",
        [
            b'{"error": "BAD_GATEWAY", "message": "upstream timeout"}',
            b'{"error":"NOT_AVAILABLE"}',
            b"NOT_AVAILABLE\n",
        ],
    )
    def test_task_file_retries_on_any_triage_error_body(
        self, mock_sleep, connector, error_body
    ):
        connector.triage_client.sample_task_file.side_effect = [
            error_body,
            b"file-content",
        ]

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result == b"file-content"
        assert connector.triage_client.sample_task_file.call_count == 2

    @pytest.mark.parametrize(
        "content",
        [
            b'{"error": "x", "data": [1, 2]}',
            b'{"error": "Login failed", "message": "bad password"}',
            b'{"error": true}',
            b'{"error": "CODE", "message": 42}',
            b'{"message": "hello"}',
            b"NOT_AVAILABLE is the first line of this real file",
            b'{"config": {"c2": "1.2.3.4"}}',
            b"<html><body>dropped phishing page</body></html>",
            b"{" + b" " * 5000 + b'"error": "x"}',
            b"{\xff not json",
        ],
    )
    def test_task_file_keeps_real_file_content(self, mock_sleep, connector, content):
        connector.triage_client.sample_task_file.return_value = content

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result == content
        mock_sleep.assert_not_called()

    def test_task_file_retries_on_bad_gateway(self, mock_sleep, connector):
        connector.triage_client.sample_task_file.side_effect = [
            _http_error(502),
            b"file-content",
        ]

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result == b"file-content"
        assert connector.triage_client.sample_task_file.call_count == 2
        mock_sleep.assert_called_once()

    def test_task_file_returns_none_after_max_attempts_on_server_error(
        self, mock_sleep, connector
    ):
        connector.triage_client.sample_task_file.side_effect = _http_error(502)

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result is None
        assert connector.triage_client.sample_task_file.call_count == 3
        assert mock_sleep.call_count == 2

    def test_task_file_skips_without_retry_on_client_error(self, mock_sleep, connector):
        connector.triage_client.sample_task_file.side_effect = _http_error(404)

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result is None
        assert connector.triage_client.sample_task_file.call_count == 1
        mock_sleep.assert_not_called()

    def test_task_file_retries_on_connection_error(self, mock_sleep, connector):
        connector.triage_client.sample_task_file.side_effect = [
            requests.ConnectionError("connection dropped"),
            b"file-content",
        ]

        result = connector._get_task_file("sample-123", "task-1", "file.bin")

        assert result == b"file-content"
        assert connector.triage_client.sample_task_file.call_count == 2

    def test_wait_for_analysis_retries_on_invalid_json(self, mock_sleep, connector):
        connector.triage_client.sample_events.side_effect = [
            _raise_json_error(),
            iter([{"status": "pending"}, {"status": "reported"}]),
        ]

        connector._wait_for_analysis("sample-123")

        assert connector.triage_client.sample_events.call_count == 2
        mock_sleep.assert_called_once()

    def test_wait_for_analysis_retries_on_connection_error(self, mock_sleep, connector):
        connector.triage_client.sample_events.side_effect = [
            RequestException("connection reset"),
            iter([{"status": "reported"}]),
        ]

        connector._wait_for_analysis("sample-123")

        assert connector.triage_client.sample_events.call_count == 2

    def test_wait_for_analysis_retries_on_event_without_status(
        self, mock_sleep, connector
    ):
        connector.triage_client.sample_events.side_effect = [
            iter([{"error": "BAD_GATEWAY", "message": "upstream timeout"}]),
            iter([{"status": "pending"}, {"status": "reported"}]),
        ]

        connector._wait_for_analysis("sample-123")

        assert connector.triage_client.sample_events.call_count == 2
        mock_sleep.assert_called_once()

    def test_wait_for_analysis_retries_on_server_error(self, mock_sleep, connector):
        connector.triage_client.sample_events.side_effect = [
            _server_error(503),
            iter([{"status": "reported"}]),
        ]

        connector._wait_for_analysis("sample-123")

        assert connector.triage_client.sample_events.call_count == 2
        mock_sleep.assert_called_once()

    def test_wait_for_analysis_does_not_retry_client_error(self, mock_sleep, connector):
        connector.triage_client.sample_events.side_effect = _server_error(404)

        with pytest.raises(ServerError):
            connector._wait_for_analysis("sample-123")

        assert connector.triage_client.sample_events.call_count == 1
        mock_sleep.assert_not_called()

    def test_wait_for_analysis_raises_when_stream_never_reports(
        self, mock_sleep, connector
    ):
        connector.triage_client.sample_events.side_effect = lambda _: iter(
            [{"status": "pending"}]
        )

        with pytest.raises(ValueError, match="did not finish after 3 attempts"):
            connector._wait_for_analysis("sample-123")

        assert connector.triage_client.sample_events.call_count == 3

    def test_wait_for_analysis_does_not_retry_failed_analysis(
        self, mock_sleep, connector
    ):
        connector.triage_client.sample_events.return_value = iter(
            [{"status": "failed"}]
        )

        with pytest.raises(ValueError, match="Analysis sample-123 failed"):
            connector._wait_for_analysis("sample-123")

        assert connector.triage_client.sample_events.call_count == 1
        mock_sleep.assert_not_called()


class TestTriageClient:
    @pytest.mark.parametrize("status_code", [404, 502])
    def test_file_download_raises_on_http_error(self, status_code):
        response = _html_response(status_code)

        with patch("connector.connector.Session") as session_cls:
            session = session_cls.return_value.__enter__.return_value
            session.merge_environment_settings.return_value = {}
            session.send.return_value = response

            with pytest.raises(requests.HTTPError):
                TriageClient("token", root_url="https://tria.ge/api").sample_task_file(
                    "sample-123", "task-1", "file.bin"
                )

    def test_file_download_returns_content_on_success(self):
        response = requests.Response()
        response.status_code = 200
        response._content = b"file-content"

        with patch("connector.connector.Session") as session_cls:
            session = session_cls.return_value.__enter__.return_value
            session.merge_environment_settings.return_value = {}
            session.send.return_value = response

            result = TriageClient(
                "token", root_url="https://tria.ge/api"
            ).sample_task_file("sample-123", "task-1", "file.bin")

        assert result == b"file-content"


def _raise_json_error():
    raise json.JSONDecodeError("Expecting value", "<html>", 0)
    yield  # noqa: unreachable - makes this a generator


class TestSendBundle:
    def test_sends_bundle_without_cleanup_of_inconsistent_objects(self, connector):
        connector.helper.stix2_create_bundle.return_value = "bundle"
        connector.helper.send_stix2_bundle.return_value = ["bundle"]

        result = connector._send_bundle(["stix-object"])

        connector.helper.stix2_create_bundle.assert_called_once_with(["stix-object"])
        connector.helper.send_stix2_bundle.assert_called_once_with("bundle")
        assert result == "Sent 1 stix bundle(s) for worker import"


class TestExtractedFileDownload:
    OBSERVABLE = {
        "id": "observable-id",
        "standard_id": "artifact--4cb2c4c1-7a3c-4e2b-9a8e-3c6f7f1b2d10",
    }
    OVERVIEW = {
        "analysis": {},
        "extracted": [
            {
                "config": {"rule": "Agenttesla", "c2": [], "credentials": []},
                "tasks": ["behavioral1"],
                "dumped_file": "memory/file.bin",
            }
        ],
    }

    @pytest.fixture(autouse=True)
    def _setup(self, connector):
        connector.identity = "identity--7b0e9c3a-5d1f-4c8e-8f2a-1e6d3b9c4a70"
        connector._send_bundle = MagicMock(return_value="sent")

    def test_skips_extracted_file_when_not_available(self, connector):
        connector._get_task_file = MagicMock(return_value=None)

        connector._process_overview_report(
            self.OBSERVABLE, self.OVERVIEW, "sample-123", "artifact"
        )

        connector._get_task_file.assert_called_once_with(
            "sample-123", "behavioral1", "memory/file.bin"
        )
        connector.helper.api.stix_cyber_observable.upload_artifact.assert_not_called()
        connector.helper.connector_logger.warning.assert_called_once()

    @patch("connector.connector.magic.from_buffer", return_value="text/plain")
    def test_uploads_extracted_file_when_available(self, _mock_magic, connector):
        connector._get_task_file = MagicMock(return_value=b"file-content")
        upload = connector.helper.api.stix_cyber_observable.upload_artifact
        upload.return_value = {
            "id": "artifact-id",
            "standard_id": "artifact--9d1e2f3a-4b5c-4d6e-8f7a-0b1c2d3e4f50",
        }

        connector._process_overview_report(
            self.OBSERVABLE, self.OVERVIEW, "sample-123", "artifact"
        )

        upload.assert_called_once()
        assert upload.call_args.kwargs["data"] == b"file-content"
        assert upload.call_args.kwargs["file_name"] == "sample-123_memory/file.bin"


class TestProcessMessageChecks:
    """TLP check done before any call to Hatching Triage."""

    @staticmethod
    def _data(object_marking, entity_type="Url"):
        return {
            "event_type": "INTERNAL_ENRICHMENT",
            "enrichment_entity": {
                "entity_type": entity_type,
                "objectMarking": object_marking,
            },
            "stix_objects": [],
        }

    def test_refuses_entity_with_one_tlp_above_max_tlp(self, connector):
        """Every TLP of the entity is checked, not only the last one."""
        connector._process_observable = MagicMock()
        data = self._data(
            [
                {"definition_type": "TLP", "definition": "TLP:RED"},
                {"definition_type": "TLP", "definition": "TLP:GREEN"},
            ]
        )

        with pytest.raises(ValueError, match="greater than MAX TLP"):
            connector._process_message(data)

        connector._process_observable.assert_not_called()

    def test_processes_supported_entity_without_tlp(self, connector):
        connector._process_observable = MagicMock(return_value="done")

        assert connector._process_message(self._data([], "StixFile")) == "done"
        connector._process_observable.assert_called_once()


class TestProcessFileUrlType:
    """Test URL observable processing."""

    def test_submits_url_when_no_analysis_found(self, connector):
        """Should submit URL for analysis when no existing analysis found."""
        observable = {
            "entity_type": "Url",
            "observable_value": "https://example.com/malware",
            "objectMarking": [],
        }
        connector._search_for_analysis = MagicMock(return_value=None)
        connector._submit_sample = MagicMock(return_value="sample-123")
        connector.triage_client.overview_report.return_value = {}
        connector._process_overview_report = MagicMock(return_value="enriched")

        result = connector._process_file(observable, "url")

        assert result == "enriched"
        connector._search_for_analysis.assert_called_once_with(
            "url:https://example.com/malware"
        )
        connector._submit_sample.assert_called_once_with(
            url="https://example.com/malware"
        )

    def test_reuses_url_analysis_when_found(self, connector):
        """Should reuse existing URL analysis without submitting new sample."""
        observable = {
            "entity_type": "Url",
            "observable_value": "https://example.com/malware",
            "objectMarking": [],
        }
        connector._search_for_analysis = MagicMock(return_value="sample-456")
        connector.triage_client.overview_report.return_value = {}
        connector._process_overview_report = MagicMock(return_value="enriched")

        result = connector._process_file(observable, "url")

        assert result == "enriched"
        connector._search_for_analysis.assert_called_once_with(
            "url:https://example.com/malware"
        )
        connector._process_overview_report.assert_called_once_with(
            observable, {}, "sample-456", "url"
        )


class TestProcessOverviewReportWithTargets:
    """Test domain and IP processing in overview reports."""

    def test_skips_private_and_reserved_ips(self, connector):
        """Should skip non-global IPs (RFC1918, loopback) and Google DNS."""
        observable = {
            "id": "observable-id",
            "standard_id": "ipv4-addr--1f8c3b2e-3c9a-4c55-9f53-6b1f1a2d4e01",
        }
        overview_dict = {
            "analysis": {},
            "targets": [
                {
                    "iocs": {
                        "ips": ["192.168.1.1", "8.8.8.8", "8.8.4.4", "1.2.3.4"],
                        "domains": [],
                    }
                }
            ],
        }
        connector.identity = "identity--7b8c3a1e-2d4f-4e6a-9b1c-3d5e7f9a1b2c"
        connector._send_bundle = MagicMock(return_value="sent")

        result = connector._process_overview_report(
            observable, overview_dict, "sample-123", "ipv4-addr"
        )

        # Only 1.2.3.4 should be added (1.2.3.4 is global and not Google DNS)
        bundle_objects = connector._send_bundle.call_args.args[0]
        ipv4_objects = [
            o
            for o in bundle_objects
            if hasattr(o, "value") and hasattr(o, "type") and "ipv4" in o.type.lower()
        ]

        assert len(ipv4_objects) == 1
        assert ipv4_objects[0].value == "1.2.3.4"
        assert result == "sent"

    def test_domain_relationships_for_different_observable_types(self, connector):
        """Domains use 'communicates-with' for artifacts/files, 'related-to' for others."""
        # Test for artifact/stixfile entity type (should use 'communicates-with')
        observable = {
            "id": "observable-id",
            "standard_id": "artifact--1f8c3b2e-3c9a-4c55-9f53-6b1f1a2d4e01",
        }
        overview_dict = {
            "analysis": {},
            "targets": [
                {
                    "iocs": {
                        "domains": ["malware.com"],
                        "ips": [],
                    }
                }
            ],
        }
        connector.identity = "identity--7b8c3a1e-2d4f-4e6a-9b1c-3d5e7f9a1b2c"
        connector._send_bundle = MagicMock(return_value="sent")

        connector._process_overview_report(
            observable, overview_dict, "sample-123", "artifact"
        )

        bundle_objects = connector._send_bundle.call_args.args[0]
        relationships = [o for o in bundle_objects if hasattr(o, "relationship_type")]

        assert len(relationships) == 1
        assert relationships[0].relationship_type == "communicates-with"


class TestProcessMessageUnsupportedType:
    """Test error handling for unsupported entity types."""

    def test_raises_for_unsupported_entity_type(self, connector):
        """Should raise ValueError for entity types other than artifact/stixfile/url."""
        observable = {
            "entity_type": "Domain",  # Domain is not supported
            "observable_value": "example.com",
            "objectMarking": [],
        }
        data = {
            "enrichment_entity": observable,
            "stix_objects": [],
            "event_type": "enrichment",
        }

        with pytest.raises(ValueError, match="not a supported entity type"):
            connector._process_message(data)

    def test_playbook_fallback_for_unsupported_type(self, connector):
        """Should send empty bundle for playbook messages with unsupported types."""
        observable = {
            "entity_type": "IPv6-Addr",  # Unsupported
            "observable_value": "2001:db8::1",
            "objectMarking": [],
        }
        stix_objects = [MagicMock(type="ipv6-addr", value="2001:db8::1")]
        data = {
            "enrichment_entity": observable,
            "stix_objects": stix_objects,
            # No event_type means it's from a playbook
        }
        connector._send_bundle = MagicMock(return_value="sent")

        connector._process_message(data)

        # Should send the original stix_objects as a fallback
        connector._send_bundle.assert_called_once_with(stix_objects)


class TestProcessOverviewReportEmptyTargets:
    """Test handling of empty or missing data structures."""

    def test_handles_empty_targets_list(self, connector):
        """Should handle when targets list is empty without crashing."""
        observable = {
            "id": "observable-id",
            "standard_id": "artifact--4cb2c4c1-7a3c-4e2b-9a8e-3c6f7f1b2d10",
        }
        overview_dict = {
            "analysis": {},
            "targets": [],  # Empty targets list
        }
        connector.identity = "identity--7b8c3a1e-2d4f-4e6a-9b1c-3d5e7f9a1b2c"
        connector._send_bundle = MagicMock(return_value="Nothing to attach")

        # Should not crash when trying to access domains[0]
        result = connector._process_overview_report(
            observable, overview_dict, "sample-123", "artifact"
        )

        # Either no bundle sent or empty bundle
        assert result == "Nothing to attach"


class TestProcessOverviewReportDetails:
    def test_converts_analysis_data_into_stix_objects(self, connector):
        observable = {
            "id": "observable-id",
            "standard_id": "artifact--4cb2c4c1-7a3c-4e2b-9a8e-3c6f7f1b2d10",
        }
        overview_dict = {
            "analysis": {
                "tags": [
                    "family:Agenttesla",
                    "botnet:ExampleBot",
                    "campaign:ExampleCampaign",
                    "other:ExampleTag",
                    "plain-tag",
                ]
            },
            "extracted": [
                {
                    "config": {
                        "rule": "Agenttesla",
                        "c2": ["https://c2.example/path", "1.2.3.4:443"],
                        "credentials": [
                            {
                                "host": "host.example",
                                "username": "user@example.com",
                                "protocol": "smtp",
                            },
                            {"username": "ignored@example.com", "protocol": "http"},
                        ],
                    },
                    "tasks": ["behavioral1"],
                    "dumped_file": "memory/file.bin",
                    "dropper": {
                        "urls": [
                            {
                                "type": "download",
                                "url": "https://dropper.example/path  ",
                            }
                        ]
                    },
                }
            ],
            "targets": [
                {
                    "iocs": {
                        "domains": ["malware.example"],
                        "ips": ["192.168.1.1", "8.8.8.8", "1.2.3.4"],
                    }
                }
            ],
            "signatures": [
                {"name": "No TTP"},
                {"name": "Process Injection", "ttp": ["T1055"]},
            ],
        }
        connector.identity = "identity--7b0e9c3a-5d1f-4c8e-8f2a-1e6d3b9c4a70"
        connector._get_task_file = MagicMock(return_value=b"file-content")
        connector._send_bundle = MagicMock(return_value="sent")
        connector.helper.api.stix_cyber_observable.upload_artifact.return_value = {
            "id": "extracted-artifact-id",
            "standard_id": "artifact--9d1e2f3a-4b5c-4d6e-8f7a-0b1c2d3e4f50",
        }

        with patch("connector.connector.magic.from_buffer", return_value="text/plain"):
            result = connector._process_overview_report(
                observable, overview_dict, "sample-123", "artifact"
            )

        assert result == "sent"
        connector.helper.api.external_reference.create.assert_called_once_with(
            source_name="Hatching Triage Sandbox Analysis",
            url="https://tria.ge/sample-123/",
            description="Hatching Triage Sandbox Analysis",
        )
        connector.helper.api.label.create.assert_any_call(
            value="Agenttesla", color=connector.family_color
        )
        connector.helper.api.label.create.assert_any_call(
            value="ExampleBot", color=connector.botnet_color
        )
        connector.helper.api.label.create.assert_any_call(
            value="ExampleCampaign", color=connector.campaign_color
        )
        connector.helper.api.label.create.assert_any_call(
            value="ExampleTag", color=connector.default_tag_color
        )
        connector.helper.api.label.create.assert_any_call(
            value="plain-tag", color=connector.default_tag_color
        )

        bundle_objects = connector._send_bundle.call_args.args[0]
        object_types = [item.type for item in bundle_objects]
        assert "note" in object_types
        assert "url" in object_types
        assert "ipv4-addr" in object_types
        assert "email-addr" in object_types
        assert "domain-name" in object_types
        assert "attack-pattern" in object_types
        assert object_types.count("relationship") == 9
        connector._get_task_file.assert_called_once_with(
            "sample-123", "behavioral1", "memory/file.bin"
        )
        connector.helper.api.stix_cyber_observable.upload_artifact.assert_called_once()

    def test_skips_extracted_config_without_rule(self, connector):
        observable = {
            "id": "observable-id",
            "standard_id": "artifact--4cb2c4c1-7a3c-4e2b-9a8e-3c6f7f1b2d10",
        }
        overview_dict = {"analysis": {}, "extracted": [{"config": {"c2": []}}]}
        connector._send_bundle = MagicMock()

        result = connector._process_overview_report(
            observable, overview_dict, "sample-123", "artifact"
        )

        assert result == "Nothing to attach"
        connector.helper.connector_logger.info.assert_any_call(
            "rule key not found, skipping..."
        )
        connector._send_bundle.assert_not_called()


class TestAnalysisLookupAndSubmission:
    @patch("connector.connector.time.sleep")
    def test_returns_none_for_search_client_error(self, _mock_sleep, connector):
        connector.triage_client.search.side_effect = _http_error(404)

        assert connector._search_for_analysis("sha256:abc") is None

        connector.helper.connector_logger.warning.assert_called_once()
        connector.triage_client.search.assert_called_once_with(
            query="sha256:abc", max=1
        )
        _mock_sleep.assert_not_called()

    @patch("connector.connector.time.sleep")
    def test_retries_search_server_error(self, mock_sleep, connector):
        connector.triage_client.search.side_effect = [
            _http_error(502),
            iter([{"id": "sample-123", "status": "reported"}]),
        ]

        assert connector._search_for_analysis("sha256:abc") == "sample-123"

        assert connector.triage_client.search.call_count == 2
        mock_sleep.assert_called_once()

    @patch("connector.connector.time.sleep")
    def test_raises_after_search_server_error_retries(self, mock_sleep, connector):
        connector.triage_client.search.side_effect = _http_error(502)

        with pytest.raises(requests.HTTPError):
            connector._search_for_analysis("sha256:abc")

        assert connector.triage_client.search.call_count == connector.max_attempts
        assert mock_sleep.call_count == connector.max_attempts - 1

    def test_waits_for_pending_existing_analysis(self, connector):
        connector.triage_client.search.return_value = iter(
            [{"id": "sample-123", "status": "pending"}]
        )
        connector._wait_for_analysis = MagicMock()

        assert connector._search_for_analysis("sha256:abc") == "sample-123"

        connector._wait_for_analysis.assert_called_once_with("sample-123")

    def test_raises_for_stixfile_without_supported_hash(self, connector):
        observable = {
            "entity_type": "StixFile",
            "observable_value": "unknown-hash",
            "hashes": [{"algorithm": "SHA-3", "hash": "unknown-hash"}],
        }
        connector._submit_sample = MagicMock()

        with pytest.raises(ValueError, match="No supported hash found"):
            connector._process_file(observable, "stixfile")

        connector.triage_client.search.assert_not_called()
        connector._submit_sample.assert_not_called()

    def test_submit_sample_file_waits_for_analysis(self, connector):
        connector.triage_client.submit_sample_file.return_value = {
            "id": "sample-file",
            "status": "pending",
        }
        connector._wait_for_analysis = MagicMock()

        result = connector._submit_sample(
            file_name="sample.bin", file_content=b"file-content"
        )

        assert result == "sample-file"
        connector.triage_client.submit_sample_file.assert_called_once()
        args = connector.triage_client.submit_sample_file.call_args.kwargs
        assert args["filename"] == "sample.bin"
        assert args["file"].read() == b"file-content"
        connector._wait_for_analysis.assert_called_once_with("sample-file")

    def test_submit_sample_url_waits_for_analysis(self, connector):
        connector.triage_client.submit_sample_url.return_value = {
            "id": "sample-url",
            "status": "pending",
        }
        connector._wait_for_analysis = MagicMock()

        result = connector._submit_sample(url="https://example.com")

        assert result == "sample-url"
        connector.triage_client.submit_sample_url.assert_called_once_with(
            url="https://example.com"
        )
        connector._wait_for_analysis.assert_called_once_with("sample-url")


class TestIPv4Validation:
    @pytest.mark.parametrize(
        "value, expected",
        [
            ("1.2.3.4", True),
            ("0.0.0.0", True),
            ("256.2.3.4", False),
            ("1.2.3", False),
            ("not-an-ip", False),
        ],
    )
    def test_identifies_valid_ipv4_addresses(self, connector, value, expected):
        assert connector._is_ipv4_address(value) is expected


class TestConnectorHelpers:
    def test_process_observable_logs_and_delegates(self, connector):
        observable = {"observable_value": "https://example.com"}
        connector._process_file = MagicMock(return_value="processed")

        result = connector._process_observable(observable, "url")

        assert result == "processed"
        connector._process_file.assert_called_once_with(observable, "url")
        connector.helper.connector_logger.info.assert_called_with(
            "Processing the observable https://example.com"
        )

    def test_hashes_file_contents(self, connector):
        contents = b"file-content"

        assert connector._get_sha256(contents) == hashlib.sha256(contents).hexdigest()

    def test_hash_candidates_are_normalized_prioritized_and_deduplicated(
        self, connector
    ):
        observable = {
            "hashes": {
                "SHA-512": "sha512-value",
                "SHA1": "shared-value",
                "SHA-256": "shared-value",
                "MD5": "shared-value",
                "SHA-3": "unsupported",
                "": "missing-algorithm",
                "SHA1-empty": "",
            }
        }

        assert connector._get_hash_candidates_from_observable(observable) == [
            ("sha256", "shared-value"),
            ("sha512", "sha512-value"),
        ]

    def test_run_listens_with_message_callback(self, connector):
        connector.run()

        connector.helper.listen.assert_called_once_with(
            message_callback=connector._process_message
        )

    def test_handles_targets_without_iocs(self, connector):
        """Should handle targets that have no iocs key."""
        observable = {
            "id": "observable-id",
            "standard_id": "artifact--4cb2c4c1-7a3c-4e2b-9a8e-3c6f7f1b2d10",
        }
        overview_dict = {
            "analysis": {},
            "targets": [
                {
                    # No 'iocs' key
                    "other_field": "value"
                }
            ],
        }
        connector.identity = "identity--7b8c3a1e-2d4f-4e6a-9b1c-3d5e7f9a1b2c"
        connector._send_bundle = MagicMock(return_value="Nothing to attach")

        # Should not crash when iocs key is missing
        result = connector._process_overview_report(
            observable, overview_dict, "sample-123", "artifact"
        )

        assert result == "Nothing to attach"


class TestBuildReportUrlVariants:
    """Test URL building with edge cases."""

    @pytest.mark.parametrize(
        "base_url,sample_id,expected",
        [
            # IPv6 addresses
            ("https://[::1]/api", "sample-123", "https://[::1]/sample-123/"),
            (
                "https://[2001:db8::1]:8443/api",
                "sample-123",
                "https://[2001:db8::1]:8443/sample-123/",
            ),
            # No port
            ("https://tria.ge/api", "sample-123", "https://tria.ge/sample-123/"),
        ],
    )
    def test_build_report_url_edge_cases(
        self, connector, base_url, sample_id, expected
    ):
        """Should correctly parse and rebuild URLs with IPv6 and ports."""
        connector.base_url = base_url
        result = connector._build_report_url(sample_id)
        assert result == expected


class TestIpv4Detection:
    """Test IPv4 address detection logic."""

    @pytest.mark.parametrize(
        "value,expected",
        [
            ("192.168.1.1", True),
            ("1.2.3.4", True),
            ("255.255.255.255", True),
            ("0.0.0.0", True),
            ("256.1.1.1", False),  # Invalid
            ("1.2.3", False),  # Incomplete
            ("1.2.3.4.5", False),  # Too many octets
            ("1.2.3.a", False),  # Non-numeric
            ("1.2.3.256", False),  # Octet > 255
            ("1.2.-1.4", False),  # Negative octet
        ],
    )
    def test_is_ipv4_address_validation(self, connector, value, expected):
        """_is_ipv4_address should correctly validate IPv4 format."""
        result = connector._is_ipv4_address(value)
        assert result == expected
