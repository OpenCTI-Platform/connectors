import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

import mwdb
import pytest
from mwdb import MWDB
from pycti import Identity, Indicator

SHA256 = "a" * 64
UPLOAD_TIME = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


@pytest.fixture
def connector():
    """Build the connector without its constructor, which calls OpenCTI and MWDB."""
    connector = MWDB.__new__(MWDB)
    connector.helper = MagicMock()
    connector.helper.api.external_reference.create.return_value = {
        "source_name": "MWDB url ref",
        "url": "https://mwdb.example/config/" + SHA256,
    }
    connector.identity = {
        "standard_id": Identity.generate_id("MWDB", "organization"),
    }
    connector.org_name = "MWDB"
    connector.mwdb_url = "https://mwdb.example/"
    connector.score = 50
    connector.create_indicators = True
    connector.create_observables = False
    connector.import_config = False
    connector.update_existing_data = False
    connector.tag_filter = None
    connector.workid = None
    return connector


def make_virus():
    return {
        "mal_tag": {"yara": [], "family": [], "runnable": [], "extra": []},
        "malware_entity": None,
        "indicator": None,
        "observable": None,
        "malware": {"sha256": SHA256, "upload_time": UPLOAD_TIME.isoformat()},
    }


def make_sample(sha256):
    return SimpleNamespace(
        data={"sha256": sha256, "upload_time": UPLOAD_TIME.isoformat()},
        sha256=sha256,
        tags=["family:emotet"],
        file_name="sample.exe",
        upload_time=UPLOAD_TIME,
        config=None,
    )


def sent_objects(connector):
    connector.helper.send_stix2_bundle.assert_called_once()
    bundle = json.loads(connector.helper.send_stix2_bundle.call_args.args[0])
    return bundle["objects"]


@pytest.mark.parametrize(
    ("config_type", "value", "expected_pattern"),
    [
        pytest.param(
            "c2-url",
            "https://esempio/a'b",
            r"[url:value = 'https://esempio/a\'b']",
            id="url-quote",
        ),
        pytest.param(
            "c2-url",
            r"https://esempio/a'b\c",
            r"[url:value = 'https://esempio/a\'b\\c']",
            id="url-quote-and-backslash",
        ),
        pytest.param(
            "c2-url",
            r"https://esempio/a\'b",
            r"[url:value = 'https://esempio/a\\\'b']",
            id="url-backslash-before-quote",
        ),
        pytest.param(
            "c2-url-ref",
            r"https://esempio/a'b\c",
            r"[url:value = 'https://esempio/a\'b\\c']",
            id="url-ref-quote-and-backslash",
        ),
        pytest.param(
            "c2-ip",
            "10.0.0.1'\\",
            "[ipv4-addr:value = '10.0.0.1\\'\\\\']",
            id="ip-quote-and-backslash",
        ),
    ],
)
def test_c2_indicator_pattern_escapes_backslashes_before_quotes(
    connector, config_type, value, expected_pattern
):
    objects = connector.process_c2(value, make_virus(), config_type)

    # stix2 parses the pattern and raises InvalidValueError when it is invalid.
    assert [obj["type"] for obj in objects] == ["indicator"]
    indicator = objects[0]
    assert indicator["name"] == value
    assert indicator["pattern"] == expected_pattern
    # The deterministic ID is computed from the pattern stored on the indicator.
    assert indicator["id"] == Indicator.generate_id(expected_pattern)
    connector.helper.connector_logger.warning.assert_not_called()


@pytest.mark.parametrize(
    ("config_type", "value", "expected_pattern"),
    [
        ("c2-url", "https://c2.example/gate.php", "https://c2.example/gate.php"),
        ("c2-url-ref", "https://c2.example/list.txt", "https://c2.example/list.txt"),
        ("c2-ip", "10.0.0.1", "10.0.0.1"),
        ("c2-ip", "10.0.0.1:443", "10.0.0.1"),
    ],
)
def test_c2_indicator_pattern_is_unchanged_for_plain_values(
    connector, config_type, value, expected_pattern
):
    object_path = "ipv4-addr:value" if config_type == "c2-ip" else "url:value"
    # The pattern the connector built before, by concatenation.
    pattern = "[" + object_path + " = '" + expected_pattern + "']"

    objects = connector.process_c2(value, make_virus(), config_type)

    assert objects[0]["pattern"] == pattern
    assert objects[0]["id"] == Indicator.generate_id(pattern)


def test_c2_ip_indicator_is_related_to_its_observable(connector):
    connector.create_observables = True
    value = "10.0.0.1'\\"

    indicator, observable, relationship = connector.process_c2(
        value, make_virus(), "c2-ip"
    )

    assert indicator["pattern"] == "[ipv4-addr:value = '10.0.0.1\\'\\\\']"
    assert observable["type"] == "ipv4-addr"
    assert observable["value"] == value
    assert relationship["source_ref"] == indicator["id"]
    assert relationship["target_ref"] == observable["id"]


def test_process_config_keeps_every_c2(connector):
    config = SimpleNamespace(
        cfg={
            "c2": [
                "https://c2.example/gate.php",
                r"https://esempio/a'b\c",
                {"host": "10.0.0.2:443"},
            ],
            "attr": {"url4cnc": ["https://esempio/list'1"]},
        }
    )

    objects = connector.process_config(config, make_virus())

    assert [obj["name"] for obj in objects if obj["type"] == "indicator"] == [
        "https://c2.example/gate.php",
        r"https://esempio/a'b\c",
        "10.0.0.2",
        "https://esempio/list'1",
    ]
    # No C2 was dropped by the per-item handler of process_config.
    connector.helper.log_error.assert_not_called()


def test_invalid_c2_pattern_skips_only_the_indicator(connector, monkeypatch):
    connector.create_observables = True
    invalid_pattern = "[ipv4-addr:value = '10.0.0.1"
    monkeypatch.setattr(
        mwdb, "_value_pattern", lambda object_path, value: invalid_pattern
    )

    objects = connector.process_c2("10.0.0.1", make_virus(), "c2-ip")

    # The observable of the C2 is still sent.
    assert [obj["type"] for obj in objects] == ["ipv4-addr"]
    connector.helper.connector_logger.warning.assert_called_once()
    meta = connector.helper.connector_logger.warning.call_args.kwargs["meta"]
    assert meta["pattern"] == invalid_pattern


def test_file_indicator_pattern_is_unchanged_for_a_sha256(connector):
    # The pattern the connector built before, by concatenation.
    pattern = "[file:hashes.'SHA-256' = '" + SHA256 + "']"

    connector.process_virus(make_sample(SHA256))

    indicators = [obj for obj in sent_objects(connector) if obj["type"] == "indicator"]
    assert len(indicators) == 1
    assert indicators[0]["pattern"] == pattern
    assert indicators[0]["id"] == Indicator.generate_id(pattern)
    connector.helper.connector_logger.warning.assert_not_called()


def test_invalid_sha256_skips_only_the_indicator(connector):
    # stix2 checks the format of a hash in a pattern, so it rejects this one
    # even when the quote and the backslash are escaped.
    sha256 = "ab'cd\\ef"

    connector.process_virus(make_sample(sha256))

    # The rest of the sample, here its malware family, is still sent.
    assert [obj["type"] for obj in sent_objects(connector)] == ["malware"]
    connector.helper.connector_logger.warning.assert_called_once()
    meta = connector.helper.connector_logger.warning.call_args.kwargs["meta"]
    assert meta["pattern"] == "[file:hashes.'SHA-256' = 'ab\\'cd\\\\ef']"
