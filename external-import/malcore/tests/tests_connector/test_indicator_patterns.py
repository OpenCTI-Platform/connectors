"""Tests for the STIX patterns of the indicators built from the Malcore feeds."""

import json
from unittest.mock import MagicMock, patch

import pytest
import stix2
from malcore import Malcore
from pycti import Indicator
from stix2.exceptions import InvalidValueError

GOOD = "a" * 64
OTHER = "b" * 64
# Same length as a SHA-256, with a quote and a backslash.
BAD = "c" * 62 + "'\\"
BAD_PATTERN = "[file:hashes.'SHA-256' = '" + "c" * 62 + r"\'\\" + "']"


@pytest.fixture
def connector():
    """Build the connector without its constructor, which reads the settings."""
    connector = Malcore.__new__(Malcore)
    connector.helper = MagicMock()
    connector.api_url = "https://malcore.example/feed"
    connector.api_key = "test-key"
    connector.update_existing_data = False
    return connector


def run_feed(connector: Malcore, feed: str, *hashes: object) -> list[dict]:
    """Run a feed that returns these hashes, and return the objects it sends."""
    items = [{"hash": value, "score": 50} for value in hashes]
    response = MagicMock()
    response.read.return_value = json.dumps({"data": {"data": items}}).encode()
    with patch("urllib.request.urlopen", return_value=response):
        getattr(connector, feed)(1767225600)

    connector.helper.log_error.assert_not_called()
    connector.helper.send_stix2_bundle.assert_called_once()
    bundle = connector.helper.send_stix2_bundle.call_args.args[0]
    return json.loads(bundle)["objects"]


def of_type(objects: list[dict], object_type: str) -> list[dict]:
    return [obj for obj in objects if obj["type"] == object_type]


@pytest.mark.parametrize(
    ("feed", "labels"), [("run_feed_threat", ["threat"]), ("run_feed_hash", None)]
)
def test_indicator_id_is_derived_from_the_pattern(connector, feed, labels):
    (indicator,) = of_type(run_feed(connector, feed, GOOD), "indicator")

    assert indicator["pattern"] == f"[file:hashes.'SHA-256' = '{GOOD}']"
    assert indicator["id"] == Indicator.generate_id(indicator["pattern"])
    assert indicator["x_opencti_main_observable_type"] == "StixFile"
    assert indicator["object_marking_refs"] == [stix2.TLP_WHITE["id"]]
    assert indicator.get("labels") == labels


def assert_bad_hash_was_logged(connector: Malcore) -> None:
    """stix2 checks the format of a hash in a pattern: it rejects this value even
    when it is escaped."""
    connector.helper.connector_logger.warning.assert_called_once()
    meta = connector.helper.connector_logger.warning.call_args.args[1]
    assert meta["pattern"] == BAD_PATTERN
    assert "is not a valid SHA-256 hash" in meta["error"]


def test_threat_feed_skips_only_the_rejected_indicator(connector):
    objects = run_feed(connector, "run_feed_threat", GOOD, BAD, OTHER)

    assert [o["name"] for o in of_type(objects, "indicator")] == [
        f"Indicator: {GOOD}",
        f"Indicator: {OTHER}",
    ]
    assert [o["name"] for o in of_type(objects, "malware")] == [
        f"Malware: {GOOD}",
        f"Malware: {BAD}",
        f"Malware: {OTHER}",
    ]
    names = {o["id"]: o["name"] for o in objects if "name" in o}
    assert [
        (names[r["source_ref"]], r["relationship_type"], names[r["target_ref"]])
        for r in of_type(objects, "relationship")
    ] == [
        (f"Indicator: {GOOD}", "indicates", f"Malware: {GOOD}"),
        (f"Indicator: {OTHER}", "indicates", f"Malware: {OTHER}"),
    ]
    assert_bad_hash_was_logged(connector)
    connector.helper.set_state.assert_called_once_with({"last_run": 1767225600})


def test_hash_feed_skips_only_the_rejected_indicator(connector):
    objects = run_feed(connector, "run_feed_hash", GOOD, BAD, OTHER)

    assert [o["pattern"] for o in of_type(objects, "indicator")] == [
        f"[file:hashes.'SHA-256' = '{GOOD}']",
        f"[file:hashes.'SHA-256' = '{OTHER}']",
    ]
    assert_bad_hash_was_logged(connector)
    connector.helper.set_state.assert_called_once_with({"last_run": 1767225600})


@pytest.mark.parametrize("feed", ["run_feed_threat", "run_feed_hash"])
@pytest.mark.parametrize("bad_hash", [None, 123])
def test_hash_that_is_not_a_string_skips_only_its_item(connector, feed, bad_hash):
    objects = run_feed(connector, feed, GOOD, bad_hash, OTHER)

    assert [o["pattern"] for o in of_type(objects, "indicator")] == [
        f"[file:hashes.'SHA-256' = '{GOOD}']",
        f"[file:hashes.'SHA-256' = '{OTHER}']",
    ]
    assert len(of_type(objects, "malware")) == (2 if feed == "run_feed_threat" else 0)
    connector.helper.connector_logger.warning.assert_called_once()
    connector.helper.set_state.assert_called_once_with({"last_run": 1767225600})


def test_error_on_another_property_is_raised(connector):
    with pytest.raises(InvalidValueError, match="created_by_ref"):
        connector._create_indicator(GOOD, created_by_ref="not-an-identity")
