"""Tests for the STIX pattern of the indicators built from Malpedia samples."""

from unittest.mock import MagicMock, patch

from malpedia_connector import MalpediaConnector
from malpedia_services import MalpediaClient
from pycti import Indicator

MALWARE_ID = "malware--2a6f1e0b-3c4d-4e6f-8a9b-0c1d2e3f4a5b"
GOOD = "a" * 64
OTHER = "b" * 64
# Same length as a SHA-256, with a quote and a backslash.
BAD = "c" * 62 + "'\\"
BAD_PATTERN = "[file:hashes.'SHA-256' = '" + "c" * 62 + r"\'\\" + "']"


def make_connector(create_observables: bool) -> MalpediaConnector:
    config = MagicMock()
    config.malpedia.auth_key.get_secret_value.return_value = "test-api-key"
    config.malpedia.default_marking = "TLP:AMBER"
    config.malpedia.create_indicators = True
    config.malpedia.create_observables = create_observables
    helper = MagicMock()
    helper.connect_name = "Malpedia"
    with patch.object(MalpediaClient, "check_api_key"):
        connector = MalpediaConnector(config=config, helper=helper)
    # Done at the start of a run: the created objects refer to this identity.
    connector.converter.generate_malpedia_stix_identity()
    return connector


def indicators(connector: MalpediaConnector) -> list:
    return [obj for obj in connector.stix_objects if obj["type"] == "indicator"]


def test_sample_indicator_id_is_derived_from_the_pattern():
    connector = make_connector(create_observables=True)

    connector._generate_samples_associated_with_malware([{"sha256": GOOD}], MALWARE_ID)

    (indicator,) = indicators(connector)
    assert indicator["pattern"] == f"[file:hashes.'SHA-256' = '{GOOD}']"
    assert indicator["id"] == Indicator.generate_id(indicator["pattern"])
    assert [r["relationship_type"] for r in connector.stix_relationships] == [
        "related-to",
        "indicates",
        "based-on",
    ]
    assert connector.stix_relationships[2]["source_ref"] == indicator["id"]


def test_rejected_sample_is_skipped_with_a_warning():
    """stix2 checks the format of a hash in a pattern: it rejects this value even
    when it is escaped."""
    connector = make_connector(create_observables=False)

    connector._generate_samples_associated_with_malware(
        [{"sha256": GOOD}, {"sha256": BAD}, {"sha256": OTHER}], MALWARE_ID
    )

    assert [obj["name"] for obj in indicators(connector)] == [GOOD, OTHER]
    assert len(connector.stix_relationships) == 2
    connector.helper.connector_logger.warning.assert_called_once()
    meta = connector.helper.connector_logger.warning.call_args.args[1]
    assert meta["pattern"] == BAD_PATTERN
    assert "is not a valid SHA-256 hash" in meta["error"]
    connector.helper.connector_logger.error.assert_not_called()
    connector.helper.metric.inc.assert_called_once_with("error_count")


def test_yara_indicator_id_is_still_derived_from_the_name():
    connector = make_connector(create_observables=True)

    connector._generate_yara_rule_associated_with_malware(
        {"tlp_white": {"win_test_auto": "rule win_test_auto { condition: true }"}},
        MALWARE_ID,
    )

    (indicator,) = indicators(connector)
    assert indicator["pattern_type"] == "yara"
    assert indicator["id"] == Indicator.generate_id("win_test_auto")
