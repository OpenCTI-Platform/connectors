import pytest
from flashpoint_connector.indicator_filter import (
    SKIP_REASON_BELOW_MIN_VERDICT,
    SKIP_REASON_EXCLUDED_TYPE,
    SKIP_REASON_NO_VERDICT,
    IndicatorFilter,
    IndicatorType,
    Verdict,
    resolve_indicator_type,
    resolve_verdict,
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


@pytest.mark.parametrize(
    "indicator, expected",
    [
        pytest.param({"score": {"value": "malicious"}}, "malicious", id="verdict"),
        pytest.param(
            {"score": {"value": " Suspicious "}}, "suspicious", id="verdict_case"
        ),
        pytest.param({"score": {"value": "unknown"}}, None, id="unknown_verdict"),
        pytest.param({"score": {"value": None}}, None, id="empty_verdict"),
        pytest.param({"score": None}, None, id="empty_score"),
        pytest.param({}, None, id="missing_score"),
    ],
)
def test_resolve_verdict(indicator, expected):
    assert resolve_verdict(indicator) == expected


@pytest.mark.parametrize(
    "verdict, rank, score",
    [
        pytest.param(Verdict.INFORMATIONAL, 0, 60, id="informational"),
        pytest.param(Verdict.SUSPICIOUS, 1, 80, id="suspicious"),
        pytest.param(Verdict.MALICIOUS, 2, 100, id="malicious"),
    ],
)
def test_verdict_rank_and_score(verdict, rank, score):
    assert verdict.rank == rank
    assert verdict.score == score


def _indicator(verdict: str | None, indicator_type: str = "ipv4") -> dict:
    if verdict is None:
        return {"type": indicator_type}
    return {"type": indicator_type, "score": {"value": verdict}}


@pytest.mark.parametrize(
    "indicator, expected",
    [
        pytest.param(
            _indicator("informational"),
            SKIP_REASON_BELOW_MIN_VERDICT,
            id="below_min_verdict",
        ),
        pytest.param(_indicator("suspicious"), None, id="equal_to_min_verdict"),
        pytest.param(_indicator("malicious"), None, id="above_min_verdict"),
        pytest.param(_indicator(None), SKIP_REASON_NO_VERDICT, id="no_verdict"),
        pytest.param(_indicator("unknown"), SKIP_REASON_NO_VERDICT, id="unknown"),
        pytest.param(
            _indicator("informational", "extracted_config"),
            None,
            id="extracted_config_exempt",
        ),
        pytest.param(
            _indicator(None, "extracted_config"),
            None,
            id="extracted_config_without_verdict_exempt",
        ),
    ],
)
def test_filter_skips_indicators_below_min_verdict(indicator, expected):
    indicator_filter = IndicatorFilter(exclude_types=[], min_verdict=Verdict.SUSPICIOUS)

    assert indicator_filter.get_skip_reason(indicator) == expected


@pytest.mark.parametrize(
    "indicator, expected",
    [
        pytest.param(_indicator(None), None, id="no_verdict_kept"),
        pytest.param(
            _indicator("informational"),
            SKIP_REASON_BELOW_MIN_VERDICT,
            id="below_min_verdict_still_skipped",
        ),
    ],
)
def test_filter_keeps_indicators_without_verdict_when_asked(indicator, expected):
    indicator_filter = IndicatorFilter(
        exclude_types=[], min_verdict=Verdict.SUSPICIOUS, keep_no_verdict=True
    )

    assert indicator_filter.get_skip_reason(indicator) == expected


@pytest.mark.parametrize(
    "indicator",
    [
        pytest.param(_indicator("informational"), id="low_verdict"),
        pytest.param(_indicator(None), id="no_verdict"),
    ],
)
def test_filter_without_min_verdict_ignores_verdicts(indicator):
    indicator_filter = IndicatorFilter(exclude_types=[], keep_no_verdict=False)

    assert indicator_filter.get_skip_reason(indicator) is None


def test_filter_checks_the_type_before_the_verdict():
    indicator_filter = IndicatorFilter(
        exclude_types=["ipv4"], min_verdict=Verdict.MALICIOUS
    )

    skip_reason = indicator_filter.get_skip_reason(_indicator("informational"))

    assert skip_reason == SKIP_REASON_EXCLUDED_TYPE
