"""Regression tests for STIX pattern escaping and invalid indicator handling."""

import json
from typing import Any
from unittest.mock import MagicMock

import pycti
import stix2
from connector import ConnectorSettings
from ipqs.builder import IPQSBuilder
from ipqs.ipqs import IPQSConnector, _stix_quote

VALID_SHA256 = "a" * 64


def _fake_settings() -> ConnectorSettings:
    settings_dict: dict[str, Any] = {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "ipqs": {"private_key": "test-private-key"},
    }

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _fake_helper() -> MagicMock:
    helper = MagicMock()
    helper.connect_confidence_level = 50
    helper.stix2_create_bundle.side_effect = lambda objs: stix2.Bundle(
        objects=objs, allow_custom=True
    ).serialize()
    helper.send_stix2_bundle.return_value = ["sent"]
    return helper


def test_stix_quote_escapes_backslashes_before_quotes_and_newlines():
    assert _stix_quote(None) == ""
    assert _stix_quote("") == ""
    assert _stix_quote(r"abc'def\ghi") == r"abc\'def\\ghi"
    assert _stix_quote("a\\'\r\nb") == "a\\\\\\'  b"

    # Quotes, backslashes, and CR/LF escaped by _stix_quote form a valid STIX pattern.
    raw_value = "user'name\\test\r\n@example.com"
    pattern = f"[email-addr:value = '{_stix_quote(raw_value)}']"
    indicator = stix2.Indicator(
        id=pycti.Indicator.generate_id(pattern),
        name="check",
        pattern=pattern,
        pattern_type="stix",
    )
    assert indicator.pattern == pattern


def test_process_artifact_creates_indicator_for_valid_sha256():
    helper = _fake_helper()
    helper.api.fetch_opencti_file.return_value = b"payload"
    connector = IPQSConnector(config=_fake_settings(), helper=helper)

    expected_pattern = f"[file:hashes.'SHA-256' = '{VALID_SHA256}']"
    connector.client.get_malware_scan_info = MagicMock(
        return_value={
            "success": True,
            "status": "completed",
            "file_hash": VALID_SHA256,
            "detected": True,
        }
    )

    observable = {
        "id": "obs-internal-id",
        "standard_id": "artifact--12345678-1234-4123-8123-123456789abc",
        "entity_type": "Artifact",
        "importFiles": [{"id": "file-1", "name": "sample.bin"}],
    }

    connector._process_artifact(observable)

    helper.send_stix2_bundle.assert_called_once()
    bundle = json.loads(helper.send_stix2_bundle.call_args.args[0])
    indicators = [obj for obj in bundle["objects"] if obj["type"] == "indicator"]
    assert len(indicators) == 1
    assert indicators[0]["pattern"] == expected_pattern
    assert indicators[0]["id"] == pycti.Indicator.generate_id(expected_pattern)


def test_process_artifact_escapes_and_skips_invalid_file_hash_without_aborting():
    helper = _fake_helper()
    helper.api.fetch_opencti_file.return_value = b"payload"
    connector = IPQSConnector(config=_fake_settings(), helper=helper)

    raw_hash = "abc'def\\ghi\r\njkl"
    expected_pattern = f"[file:hashes.'SHA-256' = '{_stix_quote(raw_hash)}']"
    connector.client.get_malware_scan_info = MagicMock(
        return_value={
            "success": True,
            "status": "completed",
            "request_id": "req-123",
            "file_hash": raw_hash,
            "detected": True,
        }
    )

    observable = {
        "id": "obs-internal-id",
        "standard_id": "artifact--12345678-1234-4123-8123-123456789abc",
        "entity_type": "Artifact",
        "importFiles": [{"id": "file-1", "name": "sample.bin"}],
    }

    connector._process_artifact(observable)

    # Pattern was escaped before stix2 validation (no grammar mismatch error),
    # rejected for invalid SHA-256 format, logged, skipped, and enrichment continued.
    helper.connector_logger.warning.assert_called_once()
    warn_meta = helper.connector_logger.warning.call_args.kwargs["meta"]
    assert warn_meta["pattern"] == expected_pattern
    assert warn_meta["indicator_id"] == pycti.Indicator.generate_id(expected_pattern)
    assert "SHA-256" in warn_meta["error"]
    helper.send_stix2_bundle.assert_called_once()
    bundle = json.loads(helper.send_stix2_bundle.call_args.args[0])
    assert [obj for obj in bundle["objects"] if obj["type"] == "indicator"] == []


def test_create_indicator_skips_invalid_stix_pattern_and_continues():
    helper = _fake_helper()
    author = stix2.Identity(
        id=pycti.Identity.generate_id("IPQS", "organization"),
        name="IPQS",
        identity_class="organization",
    )
    observable = {
        "id": "obs-internal-id",
        "standard_id": "artifact--12345678-1234-4123-8123-123456789abc",
        "entity_type": "Artifact",
    }
    builder = IPQSBuilder(helper, author, observable, score=80)

    builder.create_indicator_based_on(
        ["malicious"],
        "[file:hashes.'SHA-256' = 'bad'quote']",
        "bad.bin",
        "broken pattern",
        detection=True,
    )
    assert len(builder.bundle) == 1
    helper.connector_logger.warning.assert_called_once()
    warn_meta = helper.connector_logger.warning.call_args.kwargs["meta"]
    assert warn_meta["pattern"] == "[file:hashes.'SHA-256' = 'bad'quote']"
    assert "error" in warn_meta

    # A subsequent valid indicator in the same enrichment run still succeeds.
    valid_pattern = f"[file:hashes.'SHA-256' = '{VALID_SHA256}']"
    builder.create_indicator_based_on(
        ["malicious"],
        valid_pattern,
        "good.bin",
        "valid pattern",
        detection=True,
    )
    indicators = [obj for obj in builder.bundle if obj["type"] == "indicator"]
    assert len(indicators) == 1
    assert indicators[0]["pattern"] == valid_pattern


def test_create_indicator_redacts_sensitive_invalid_pattern():
    helper = _fake_helper()
    author = stix2.Identity(
        id=pycti.Identity.generate_id("IPQS", "organization"),
        name="IPQS",
        identity_class="organization",
    )
    observable = {
        "id": "obs-internal-id",
        "standard_id": "email-addr--12345678-1234-4123-8123-123456789abc",
        "entity_type": "Email-Addr",
    }
    builder = IPQSBuilder(helper, author, observable, score=80)

    builder.create_indicator_based_on(
        ["malicious"],
        "[email-addr:value = 'secret'value@example.com']",
        "secret@example.com",
        "sensitive pattern",
        sensitive=True,
    )

    helper.connector_logger.warning.assert_called_once()
    warn_meta = helper.connector_logger.warning.call_args.kwargs["meta"]
    assert warn_meta["pattern"] == "***REDACTED-PATTERN***"
    assert "error" not in warn_meta
