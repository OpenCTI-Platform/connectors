import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import MagicMock, patch

import pytest
import requests
from requests.adapters import HTTPAdapter
from rflib.rf_client import (
    ENTITY_MATCH_PATH,
    FUSION_TIMEOUT,
    LINKS_PATH,
    REQUEST_TIMEOUT,
    RFClient,
    RFSession,
)


def _build_client():
    helper = MagicMock()
    client = RFClient(token="test-token", helper=helper)
    client.session = MagicMock()
    return client


def _response(data):
    response = MagicMock()
    response.json.return_value = {"data": data}
    return response


# Scenario: entities are enriched in batches of 100 and all results are aggregated
def test_get_entities_links_processes_all_entities_in_batches_of_100():
    client = _build_client()
    entities_id = [f"id-{i}" for i in range(250)]
    client.session.post.side_effect = [
        _response([{"entity": {"id": "batch-0"}, "links": []}]),
        _response([{"entity": {"id": "batch-1"}, "links": []}]),
        _response([{"entity": {"id": "batch-2"}, "links": []}]),
    ]

    result = client.get_entities_links(entities_id)

    assert client.session.post.call_count == 3
    sent_batches = [
        call.kwargs["json"]["entities"] for call in client.session.post.call_args_list
    ]
    assert [len(batch) for batch in sent_batches] == [100, 100, 50]
    assert sent_batches[0] == entities_id[:100]
    assert sent_batches[2] == entities_id[200:]
    assert result == [
        {"entity": {"id": "batch-0"}, "links": []},
        {"entity": {"id": "batch-1"}, "links": []},
        {"entity": {"id": "batch-2"}, "links": []},
    ]


# Scenario: a single request is made when there are 100 or fewer entities
def test_get_entities_links_single_batch_below_limit():
    client = _build_client()
    entities_id = ["id-0", "id-1", "id-2"]
    client.session.post.return_value = _response([{"entity": {"id": "id-0"}}])

    result = client.get_entities_links(entities_id)

    client.session.post.assert_called_once_with(
        LINKS_PATH, json={"entities": entities_id}
    )
    assert result == [{"entity": {"id": "id-0"}}]


# Scenario: aliases combine well-known common names and the full alias list (issue #7118)
def test_get_entity_aliases_combines_common_names_and_aliases():
    client = _build_client()
    client.session.get.return_value = _response(
        {
            "id": "entity-1",
            "type": "Organization",
            "attributes": {
                "name": "APT28",
                "common_names": ["Fancy Bear"],
                "alias": ["Fancy Bear", "Sofacy", ""],
                "is_threat_actor": True,
            },
        }
    )

    aliases = client.get_entity_aliases("entity-1")

    client.session.get.assert_called_once_with(f"{ENTITY_MATCH_PATH}/entity-1")
    # Common names first, deduplicated, empty values removed
    assert aliases == ["Fancy Bear", "Sofacy"]


# Scenario: an entity without alias data returns an empty list (issue #7118)
def test_get_entity_aliases_returns_empty_list_when_no_alias():
    client = _build_client()
    client.session.get.return_value = _response(
        {
            "id": "entity-2",
            "type": "Person",
            "attributes": {
                "name": "Lone Wolf",
                "common_names": [],
                "alias": [],
                "is_threat_actor": True,
            },
        }
    )

    assert client.get_entity_aliases("entity-2") == []


# Scenario: an API error is swallowed and yields no aliases (issue #7118)
def test_get_entity_aliases_returns_empty_list_on_error():
    client = _build_client()
    client.session.get.side_effect = requests.RequestException("boom")

    assert client.get_entity_aliases("entity-3") == []
    client.helper.connector_logger.warning.assert_called_once()


# Scenario: every call of the client session gets a timeout, fusion files a longer one
def test_session_applies_default_timeout_and_fusion_override():
    client = RFClient(token="test-token", helper=MagicMock())

    with patch("requests.Session.request") as mock_request:
        client.session.get("https://example.test")
        assert mock_request.call_args.kwargs["timeout"] == REQUEST_TIMEOUT
        client.get_fusion_file("/some/path")
        assert mock_request.call_args.kwargs["timeout"] == FUSION_TIMEOUT


# Scenario: a persistent 503 is retried, then surfaces as HTTPError for the callers
def test_session_retries_503_then_raises_http_error():
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(503)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    session = RFSession({})
    retry = session.get_adapter("https://api.recordedfuture.com").max_retries
    session.mount("http://", HTTPAdapter(max_retries=retry.new(backoff_factor=0)))

    try:
        with pytest.raises(requests.exceptions.HTTPError):
            session.get(f"http://127.0.0.1:{server.server_port}/x").raise_for_status()
    finally:
        server.shutdown()

    assert len(hits) == 4  # the first attempt and 3 retries


# Scenario: the entitlement check goes through the session, so it has a timeout
def test_check_vul_entitlement_uses_the_session():
    client = _build_client()

    assert client.check_vul_entitlement() is True
    client.session.head.assert_called_once()


# Scenario: Links API fails without an HTTP response (e.g. connection reset / timeout)
def test_get_entities_links_handles_request_error_without_response():
    client = _build_client()
    client.session.post.side_effect = requests.ConnectionError("connection reset")

    result = client.get_entities_links(["id-0", "id-1"])

    assert result is None
    assert client.last_links_batch_failed is True
    client.helper.connector_logger.warning.assert_called_once()
    call = client.helper.connector_logger.warning.call_args
    assert call.args == ("[API] Error while fetching data from Links API",)
    assert call.kwargs["meta"]["url"] == LINKS_PATH
    assert "connection reset" in call.kwargs["meta"]["error"]
    assert "error_response" not in call.kwargs["meta"]
    client.helper.connector_logger.error.assert_not_called()


# Scenario: Links API returns a non-JSON HTTP error body (e.g. HTML 502 from proxy)
def test_get_entities_links_handles_non_json_error_response():
    client = _build_client()
    bad_response = MagicMock()
    bad_response.json.side_effect = ValueError("not json")
    bad_response.text = "<html>502 Bad Gateway</html>"
    client.session.post.side_effect = requests.HTTPError(
        "502 Server Error", response=bad_response
    )

    result = client.get_entities_links(["id-0"])

    assert result is None
    assert client.last_links_batch_failed is True
    client.helper.connector_logger.warning.assert_called_once()
    call = client.helper.connector_logger.warning.call_args
    assert call.args == ("[API] Error while fetching data from Links API",)
    assert call.kwargs["meta"]["url"] == LINKS_PATH
    assert call.kwargs["meta"]["error_response"] == "<html>502 Bad Gateway</html>"
    client.helper.connector_logger.error.assert_not_called()


# Scenario: Links API returns a JSON error body without a "message" field
def test_get_entities_links_handles_json_error_without_message_key():
    client = _build_client()
    err_response = MagicMock()
    err_response.json.return_value = {"error": "upstream failure"}
    client.session.post.side_effect = requests.HTTPError(
        "500 Server Error", response=err_response
    )

    result = client.get_entities_links(["id-0"])

    assert result is None
    assert client.last_links_batch_failed is True
    client.helper.connector_logger.warning.assert_called_once()
    call = client.helper.connector_logger.warning.call_args
    assert call.args == ("[API] Error while fetching data from Links API",)
    assert call.kwargs["meta"]["error_response"] == "{'error': 'upstream failure'}"
    client.helper.connector_logger.error.assert_not_called()


# Scenario: one failing batch does not discard entities from successful batches
def test_get_entities_links_preserves_other_batches_when_one_batch_fails():
    client = _build_client()
    entities_id = [f"id-{i}" for i in range(250)]
    client.session.post.side_effect = [
        _response([{"entity": {"id": "batch-0"}, "links": []}]),
        requests.Timeout("read timed out"),
        _response([{"entity": {"id": "batch-2"}, "links": []}]),
    ]

    result = client.get_entities_links(entities_id)

    assert client.session.post.call_count == 3
    assert result == [
        {"entity": {"id": "batch-0"}, "links": []},
        {"entity": {"id": "batch-2"}, "links": []},
    ]
    assert client.last_links_batch_failed is True
    client.helper.connector_logger.warning.assert_called_once()
    call = client.helper.connector_logger.warning.call_args
    assert call.args == ("[API] Error while fetching data from Links API",)
    assert "read timed out" in call.kwargs["meta"]["error"]
    client.helper.connector_logger.error.assert_not_called()


# Scenario: malformed 200 payload (missing or non-list "data") is logged and skipped safely
def test_get_entities_links_handles_malformed_200_payload():
    client = _build_client()
    bad_ok = MagicMock()
    bad_ok.json.return_value = {"data": None}
    client.session.post.return_value = bad_ok

    result = client.get_entities_links(["id-0"])

    assert result is None
    assert client.last_links_batch_failed is True
    client.helper.connector_logger.warning.assert_called_once()
    call = client.helper.connector_logger.warning.call_args
    assert call.args == ("[API] Unexpected payload format from Links API",)
    assert call.kwargs["meta"]["url"] == LINKS_PATH
    assert call.kwargs["meta"]["error_response"] == "{'data': None}"
    client.helper.connector_logger.error.assert_not_called()
