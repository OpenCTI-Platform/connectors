import pytest
from flashpoint_connector.indicator_filter import (
    SKIP_REASON_EXCLUDED_TYPE,
    IndicatorFilter,
    IndicatorType,
    resolve_indicator_type,
)


@pytest.mark.parametrize(
    "raw_type, expected",
    [
        pytest.param("ipv4", "ipv4", id="canonical"),
        pytest.param("IPv4-Addr", "ipv4", id="alias_ignoring_case"),
        pytest.param(" hostname ", "domain", id="alias_with_spaces"),
        pytest.param("sha256", "file", id="hash_alias"),
        pytest.param("autonomous-system", "asn", id="asn_alias"),
        pytest.param("extracted_config", "extracted_config", id="extracted_config"),
        pytest.param("unknown", None, id="unknown_type"),
        pytest.param("", None, id="empty_type"),
        pytest.param(None, None, id="missing_type"),
    ],
)
def test_resolve_indicator_type(raw_type, expected):
    assert resolve_indicator_type(raw_type) == expected


@pytest.mark.parametrize("indicator_type", list(IndicatorType))
def test_resolve_indicator_type_maps_each_type_to_itself(indicator_type):
    assert resolve_indicator_type(indicator_type.value) is indicator_type


def test_filter_without_settings_keeps_every_indicator():
    indicator_filter = IndicatorFilter(exclude_types=[])

    assert indicator_filter.get_skip_reason({"type": "ipv4"}) is None


@pytest.mark.parametrize(
    "indicator",
    [
        pytest.param({"type": "ipv4"}, id="canonical_type"),
        pytest.param({"type": "md5"}, id="alias_of_excluded_type"),
    ],
)
def test_filter_skips_excluded_types(indicator):
    indicator_filter = IndicatorFilter(exclude_types=["ipv4", "file"])

    assert indicator_filter.get_skip_reason(indicator) == SKIP_REASON_EXCLUDED_TYPE


@pytest.mark.parametrize(
    "indicator",
    [
        pytest.param({"type": "domain"}, id="other_type"),
        pytest.param({"type": "unknown"}, id="unknown_type"),
        pytest.param({}, id="missing_type"),
    ],
)
def test_filter_keeps_types_not_excluded(indicator):
    indicator_filter = IndicatorFilter(exclude_types=["ipv4", "file"])

    assert indicator_filter.get_skip_reason(indicator) is None


@pytest.mark.parametrize(
    "raw_type, expected",
    [
        pytest.param("ipv4", True, id="excluded_type"),
        pytest.param("SHA1", True, id="alias_of_excluded_type"),
        pytest.param("url", False, id="other_type"),
        pytest.param(None, False, id="missing_type"),
    ],
)
def test_is_excluded_type(raw_type, expected):
    indicator_filter = IndicatorFilter(exclude_types=["ipv4", "file"])

    assert indicator_filter.is_excluded_type(raw_type) is expected
