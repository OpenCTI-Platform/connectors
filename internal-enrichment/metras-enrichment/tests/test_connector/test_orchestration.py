"""Orchestration tests for the Enrichment connector (helper + client mocked)."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from connector.connector import MetrasEnrichmentConnector
from connectors_sdk.models.enums import TLPLevel
from metras_client import MetrasAPIError
from pydantic import SecretStr

IPV4_ID = "ipv4-addr--11111111-1111-4111-8111-111111111111"
FILE_ID = "file--22222222-2222-4222-8222-222222222222"
TLP_RED = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"


def _enr(max_tlp=TLPLevel.AMBER_STRICT):
    cfg = SimpleNamespace(
        metras=SimpleNamespace(
            api_base_url="http://x/api",
            api_key=SecretStr("k"),
            verify_ssl=True,
        ),
        connector=SimpleNamespace(scope=["IPv4-Addr", "StixFile"], max_tlp=max_tlp),
    )
    helper = MagicMock()
    helper.connect_confidence_level = 50
    helper.stix2_create_bundle.return_value = "{}"
    helper.send_stix2_bundle.return_value = [1]
    conn = MetrasEnrichmentConnector(cfg, helper)
    conn.client = MagicMock()
    return conn, helper


def test_out_of_scope_returns_message():
    conn, _ = _enr()
    msg = conn.process_message(
        {"stix_entity": {"type": "Domain-Name", "id": "domain-name--x"}}
    )
    assert "not in scope" in msg


def test_file_alias_is_in_scope():
    conn, _ = _enr()
    assert conn.entity_in_scope("file") is True  # file -> stixfile alias


def test_missing_stix_id_returns_original_bundle():
    # Playbook-compatible: a missing STIX id is a no-enrichment path, not a crash.
    conn, _ = _enr()
    msg = conn.process_message(
        {"stix_entity": {"type": "IPv4-Addr", "value": "1.2.3.4"}}
    )
    assert "original bundle returned" in msg


def test_out_of_scope_forwards_original_bundle():
    # The original bundle must be passed through unchanged when out of scope.
    conn, helper = _enr()
    original = [{"type": "domain-name", "id": "domain-name--x", "value": "e.com"}]
    msg = conn.process_message(
        {
            "stix_objects": original,
            "stix_entity": {"type": "Domain-Name", "id": "domain-name--x"},
        }
    )
    assert "not in scope" in msg and "original bundle returned" in msg
    helper.stix2_create_bundle.assert_called_once()
    assert helper.stix2_create_bundle.call_args[0][0] == original


def test_tlp_gate_blocks_above_max():
    conn, _ = _enr(max_tlp=TLPLevel.GREEN)
    msg = conn.process_message(
        {
            "stix_entity": {
                "type": "IPv4-Addr",
                "id": IPV4_ID,
                "value": "1.2.3.4",
                "object_marking_refs": [TLP_RED],
            }
        }
    )
    assert "exceeds max" in msg


def test_ipv4_hit_sends_bundle_with_cleanup_flag():
    conn, helper = _enr()
    conn.client.alerts_by_agent_ip.return_value = {"data": [{"alert_name": "r1"}]}
    conn.client.list_endpoints.return_value = {"endpoints": []}
    msg = conn.process_message(
        {"stix_entity": {"type": "IPv4-Addr", "id": IPV4_ID, "value": "10.0.0.1"}}
    )
    assert "Sent" in msg
    _, kwargs = helper.send_stix2_bundle.call_args
    assert kwargs.get("cleanup_inconsistent_bundle") is True


def test_file_hit_builds_note_and_system_and_sends_bundle():
    conn, helper = _enr()
    conn.client.binary_by_hash.return_value = {
        "data": [
            {
                "name": "evil.dll",
                "publisher": "Unknown",
                "signer": "n/a",
                "signature_status": "Unsigned",
                "runnability_status": "banned",
                "first_seen": "2025-11-01T00:00:00Z",
                "last_seen": "2025-11-12T00:00:00Z",
                "first_endpoint_name": "HOST-1",
            }
        ]
    }
    msg = conn.process_message(
        {
            "stix_entity": {
                "type": "StixFile",
                "id": FILE_ID,
                "hashes": {"SHA-256": "a" * 64},
            }
        }
    )
    assert "Sent" in msg
    _, kwargs = helper.send_stix2_bundle.call_args
    assert kwargs.get("cleanup_inconsistent_bundle") is True
    # The enriched bundle carries the binary Note + matched System identity.
    objects = helper.stix2_create_bundle.call_args[0][0]
    types = {o["type"] for o in objects}
    assert "note" in types and "identity" in types and "relationship" in types


def test_all_lookups_fail_returns_original_bundle():
    # When every external lookup fails, the connector logs the error but still
    # passes the original bundle through (playbook-safe) instead of raising.
    conn, _ = _enr()
    boom = MagicMock(side_effect=Exception("x"))
    conn.client.alerts_by_agent_ip = boom
    conn.client.list_endpoints = boom
    msg = conn.process_message(
        {"stix_entity": {"type": "IPv4-Addr", "id": IPV4_ID, "value": "10.0.0.1"}}
    )
    assert "All Metras lookups failed" in msg


def test_rejected_api_key_raises_after_forwarding_original_bundle():
    # A 401/403 must surface as a work error (raise), not as a silent "no data";
    # the original bundle is still sent first so a playbook can continue.
    import pytest

    conn, helper = _enr()
    denied = MagicMock(
        side_effect=MetrasAPIError(
            "Authentication failed (HTTP 401) for /v1/edr/alerts. Check METRAS_API_KEY.",
            401,
        )
    )
    conn.client.alerts_by_agent_ip = denied
    conn.client.list_endpoints = denied
    original = [{"type": "ipv4-addr", "id": IPV4_ID, "value": "10.0.0.1"}]
    with pytest.raises(MetrasAPIError, match="Check METRAS_API_KEY"):
        conn.process_message(
            {
                "stix_entity": {
                    "type": "IPv4-Addr",
                    "id": IPV4_ID,
                    "value": "10.0.0.1",
                },
                "stix_objects": original,
            }
        )
    helper.stix2_create_bundle.assert_called_once_with(original)
    helper.send_stix2_bundle.assert_called_once()


def test_server_error_on_every_lookup_still_returns_original_bundle():
    # Only an authentication failure raises: other failures keep the old behaviour.
    conn, _ = _enr()
    broken = MagicMock(side_effect=MetrasAPIError("Metras API error (HTTP 500)", 500))
    conn.client.alerts_by_agent_ip = broken
    conn.client.list_endpoints = broken
    msg = conn.process_message(
        {"stix_entity": {"type": "IPv4-Addr", "id": IPV4_ID, "value": "10.0.0.1"}}
    )
    assert "All Metras lookups failed" in msg


def test_empty_ipv4_value_skips_lookup():
    # An IPv4 observable with no value must NOT trigger a broad agent_ip="" query.
    conn, _ = _enr()
    conn.client.alerts_by_agent_ip = MagicMock()
    conn.client.list_endpoints = MagicMock()
    msg = conn.process_message(
        {"stix_entity": {"type": "IPv4-Addr", "id": IPV4_ID, "value": ""}}
    )
    assert "No Metras fleet data" in msg
    conn.client.alerts_by_agent_ip.assert_not_called()
    conn.client.list_endpoints.assert_not_called()


def test_tlp_gate_checks_every_tlp():
    conn, _ = _enr(max_tlp=TLPLevel.AMBER)
    tlp_green = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"
    msg = conn.process_message(
        {
            "stix_entity": {
                "type": "IPv4-Addr",
                "id": IPV4_ID,
                "value": "1.2.3.4",
                "object_marking_refs": [TLP_RED, tlp_green],
            }
        }
    )
    assert "exceeds max" in msg
    conn.client.alerts_by_agent_ip.assert_not_called()
