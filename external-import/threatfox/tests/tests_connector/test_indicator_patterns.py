"""Tests for the STIX patterns of the indicators built from ThreatFox IOCs."""

import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
import src.__main__ as threatfox_module
from pycti import Indicator
from src.__main__ import ALL_TYPES, FeedRow, ThreatFox
from stix2.exceptions import InvalidValueError

MD5 = "44d88612fea8a8f36de82e1278abb02f"
SHA1 = "3395856ce81f2b7382dee72602f798b642f14140"
SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


@pytest.fixture
def connector():
    connector = ThreatFox.__new__(ThreatFox)
    connector.helper = MagicMock()
    connector.identity = {
        "standard_id": "identity--5d1c3a4e-9a43-4f0e-9d0c-2f5b7a1e8c11"
    }
    connector.create_indicators = True
    connector.default_x_opencti_score = 50
    connector.x_opencti_score_ip = None
    connector.x_opencti_score_domain = None
    connector.x_opencti_score_url = None
    connector.x_opencti_score_hash = None
    return connector


def make_ioc(ioc_type: str, value: str) -> FeedRow:
    ioc = MagicMock(spec=FeedRow)
    ioc.id = "1"
    ioc.first_seen = datetime(2026, 1, 2, tzinfo=UTC)
    ioc.type = ioc_type
    ioc.value = value
    ioc.reference = ""
    ioc.tags = []
    ioc.confidence_level = 75
    ioc.malware_printable = "Mozi"
    ioc.fk_malware = "elf.mozi"
    ioc.malware_aliases = []
    ioc.threat_type = "botnet_cc"
    ioc.reporter = "reporter"
    return ioc


@pytest.mark.parametrize(
    ("ioc_type", "value", "expected_pattern"),
    [
        ("ip:port", r"1.2.3.4'\x:443", r"[ipv4-addr:value = '1.2.3.4\'\\x']"),
        ("domain", r"bad'exa\mple.com", r"[domain-name:value = 'bad\'exa\\mple.com']"),
        ("url", r"https://esempio/a'b\c", r"[url:value = 'https://esempio/a\'b\\c']"),
        ("url", r"https://esempio/a\'b", r"[url:value = 'https://esempio/a\\\'b']"),
        ("ip:port", "1.2.3.4:443", "[ipv4-addr:value = '1.2.3.4']"),
        ("domain", "bad.example", "[domain-name:value = 'bad.example']"),
        ("url", "http://bad.example/a", "[url:value = 'http://bad.example/a']"),
        ("md5_hash", MD5, f"[file:hashes.MD5 = '{MD5}']"),
        ("sha1_hash", SHA1, f"[file:hashes.SHA1 = '{SHA1}']"),
        ("sha256_hash", SHA256, f"[file:hashes.'SHA-256' = '{SHA256}']"),
    ],
)
def test_value_is_escaped_in_the_pattern(connector, ioc_type, value, expected_pattern):
    observable, indicator = connector.process_row_observable(make_ioc(ioc_type, value))

    assert observable is not None
    assert indicator["pattern"] == expected_pattern
    assert indicator["id"] == Indicator.generate_id(expected_pattern)
    connector.helper.connector_logger.warning.assert_not_called()


@pytest.mark.parametrize(
    "object_path", ["file:hashes.MD5", "file:hashes.SHA1", "file:hashes.'SHA-256'"]
)
def test_hash_with_quote_and_backslash_is_escaped(object_path):
    """stix2 rejects such a hash, in the File observable first, even when it is
    escaped: only the pattern text can be checked."""
    pattern = threatfox_module._value_pattern(object_path, r"ab'c\d")

    assert pattern == rf"[{object_path} = 'ab\'c\\d']"


def test_rejected_pattern_skips_only_the_indicator(connector, monkeypatch):
    monkeypatch.setattr(threatfox_module, "_value_pattern", lambda *_: "[invalid")

    objects = list(connector.process_row(make_ioc("url", "http://bad.example/")))

    assert [obj["type"] for obj in objects] == ["url", "malware"]
    connector.helper.connector_logger.warning.assert_called_once()


def test_error_on_another_property_is_raised(connector):
    ioc = make_ioc("url", "http://bad.example/")
    ioc.confidence_level = "not-a-number"

    with pytest.raises(InvalidValueError, match="confidence"):
        connector.process_row_observable(ioc)


def test_rejected_pattern_does_not_stop_the_run(connector, monkeypatch):
    build_pattern = threatfox_module._value_pattern
    monkeypatch.setattr(
        threatfox_module,
        "_value_pattern",
        lambda path, value: (
            "[invalid" if "rejected" in value else build_pattern(path, value)
        ),
    )
    connector.ioc_to_import = [ALL_TYPES]
    connector.threatfox_import_offline = True
    rejected = "http://rejected.example/"
    quoted = r"https://esempio/a'b\c"
    connector.fetch_rows = MagicMock(
        return_value=iter([make_ioc("url", rejected), make_ioc("url", quoted)])
    )
    now = datetime(2026, 1, 3, tzinfo=UTC)

    assert connector.import_data({}, now, int(now.timestamp())) is True

    bundle = json.loads(connector.helper.send_stix2_bundle.call_args.args[0])
    urls = [o["value"] for o in bundle["objects"] if o["type"] == "url"]
    assert urls == [rejected, quoted]
    indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
    assert [o["name"] for o in indicators] == [quoted]
    assert indicators[0]["pattern"] == r"[url:value = 'https://esempio/a\'b\\c']"
    connector.helper.connector_logger.warning.assert_called_once()
    connector.helper.set_state.assert_called_once()
