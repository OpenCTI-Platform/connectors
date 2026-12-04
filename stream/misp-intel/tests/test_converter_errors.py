"""
Tests for the errors raised by the STIX to MISP conversion.

The converter and ``convert_stix_bundle_to_misp_event`` no longer hide a
failure behind a ``None`` return: the original exception propagates to the
connector. A ``None`` return stays reserved for data conditions (a bundle
without objects).
"""

from unittest.mock import MagicMock, patch

import pytest
from misp_intel_connector.stix_to_misp_converter import STIXtoMISPConverter
from misp_intel_connector.utils import convert_stix_bundle_to_misp_event

REPORT_ID = "report--33333333-3333-3333-3333-333333333333"
INDICATOR_ID = "indicator--44444444-4444-4444-4444-444444444444"


def _bundle():
    return {
        "type": "bundle",
        "id": "bundle--66666666-6666-6666-6666-666666666666",
        "objects": [
            {
                "type": "report",
                "spec_version": "2.1",
                "id": REPORT_ID,
                "name": "Test report",
                "created": "2026-01-01T00:00:00.000Z",
                "modified": "2026-01-01T00:00:00.000Z",
                "published": "2026-01-01T00:00:00.000Z",
                "object_refs": [INDICATOR_ID],
            },
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": INDICATOR_ID,
                "pattern": "[ipv4-addr:value = '198.51.100.1']",
                "pattern_type": "stix",
                "valid_from": "2026-01-01T00:00:00.000Z",
            },
        ],
    }


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.connector_logger = MagicMock()
    return helper


@pytest.fixture
def config():
    config = MagicMock()
    config.misp.distribution_level = 1
    config.misp.marking_types_to_convert = "TLP,PAP"
    config.misp.get_marking_types_allowlist.return_value = {"TLP", "PAP"}
    return config


@pytest.fixture
def converter(helper, config):
    return STIXtoMISPConverter(helper, config)


def test_convert_bundle_to_event_reraises_object_conversion_error(converter):
    with patch.object(
        STIXtoMISPConverter, "_process_indicator", side_effect=RuntimeError("boom")
    ):
        with pytest.raises(RuntimeError, match="boom"):
            converter.convert_bundle_to_event(_bundle())


def test_convert_bundle_to_event_returns_event_when_nothing_fails(converter):
    event = converter.convert_bundle_to_event(_bundle(), custom_uuid=None)

    assert event is not None
    assert event["info"] == "Test report"


def test_convert_bundle_to_event_returns_none_without_objects(converter):
    assert converter.convert_bundle_to_event({"type": "bundle"}) is None


def test_convert_stix_bundle_to_misp_event_reraises_conversion_error(helper, config):
    with patch.object(
        STIXtoMISPConverter, "_process_indicator", side_effect=RuntimeError("boom")
    ):
        with pytest.raises(RuntimeError, match="boom"):
            convert_stix_bundle_to_misp_event(_bundle(), helper, config)


def test_convert_stix_bundle_to_misp_event_returns_none_without_objects(helper, config):
    assert convert_stix_bundle_to_misp_event({"type": "bundle"}, helper, config) is None
    helper.connector_logger.error.assert_called_once()


@pytest.mark.parametrize(
    "timestamp",
    ["not-a-date", "", None, 12345],
    ids=["invalid-string", "empty-string", "none", "integer"],
)
def test_stix_timestamp_to_misp_falls_back_to_now_for_invalid_input(
    converter, timestamp
):
    # None and an integer have no .replace(): AttributeError, same fallback
    result = converter._stix_timestamp_to_misp(timestamp)

    assert isinstance(result, int)
    assert result > 1700000000


def test_stix_timestamp_to_misp_converts_valid_timestamp(converter):
    assert converter._stix_timestamp_to_misp("2026-01-01T00:00:00.000Z") == 1767225600
