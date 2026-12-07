from datetime import datetime, timedelta, timezone

import pytest
from flashpoint_connector.indicator_filter import (
    SKIP_REASON_BELOW_MIN_VERDICT,
    SKIP_REASON_EXCLUDED_TYPE,
    SKIP_REASON_NO_ATTRIBUTION,
    SKIP_REASON_NO_VERDICT,
    SKIP_REASON_TOO_OLD,
    IndicatorFilter,
    IndicatorType,
    Verdict,
    has_attribution,
    resolve_indicator_type,
    resolve_last_seen,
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


@pytest.mark.parametrize(
    "indicator, expected",
    [
        pytest.param(
            {"last_seen_at": "2026-03-06T12:00:00Z"},
            datetime(2026, 3, 6, 12, tzinfo=timezone.utc),
            id="last_seen_at",
        ),
        pytest.param(
            {
                "last_seen_at": "2026-03-06T12:00:00Z",
                "latest_sighting": {"sighted_at": "2026-03-07T12:00:00Z"},
            },
            datetime(2026, 3, 6, 12, tzinfo=timezone.utc),
            id="last_seen_at_first",
        ),
        pytest.param(
            {"latest_sighting": {"sighted_at": "2026-03-07T12:00:00+00:00"}},
            datetime(2026, 3, 7, 12, tzinfo=timezone.utc),
            id="latest_sighting_fallback",
        ),
        pytest.param(
            {"last_seen_at": "not-a-date", "latest_sighting": None},
            None,
            id="invalid_date",
        ),
        pytest.param(
            {"last_seen_at": "2026-03-06T12:00:00"},
            datetime(2026, 3, 6, 12, tzinfo=timezone.utc),
            id="no_offset_read_as_utc",
        ),
        pytest.param({}, None, id="no_date"),
    ],
)
def test_resolve_last_seen(indicator, expected):
    assert resolve_last_seen(indicator) == expected


def _days_ago(days: int) -> str:
    return (datetime.now(tz=timezone.utc) - timedelta(days=days)).isoformat()


@pytest.mark.parametrize(
    "indicator, expected",
    [
        pytest.param(
            {"last_seen_at": _days_ago(31)}, SKIP_REASON_TOO_OLD, id="too_old"
        ),
        pytest.param({"last_seen_at": _days_ago(29)}, None, id="recent"),
        pytest.param(
            {"latest_sighting": {"sighted_at": _days_ago(31)}},
            SKIP_REASON_TOO_OLD,
            id="too_old_from_latest_sighting",
        ),
        pytest.param({}, None, id="no_date_kept"),
    ],
)
def test_filter_skips_indicators_older_than_max_age(indicator, expected):
    indicator_filter = IndicatorFilter(exclude_types=[], max_age=timedelta(days=30))

    assert indicator_filter.get_skip_reason(indicator) == expected


def test_filter_without_max_age_ignores_dates():
    indicator_filter = IndicatorFilter(exclude_types=[])

    assert indicator_filter.get_skip_reason({"last_seen_at": _days_ago(3650)}) is None


def test_filter_checks_the_verdict_before_the_age():
    indicator_filter = IndicatorFilter(
        exclude_types=[], min_verdict=Verdict.MALICIOUS, max_age=timedelta(days=30)
    )
    indicator = {"score": {"value": "informational"}, "last_seen_at": _days_ago(31)}

    assert indicator_filter.get_skip_reason(indicator) == SKIP_REASON_BELOW_MIN_VERDICT


@pytest.mark.parametrize(
    "indicator, expected",
    [
        pytest.param(
            {"sightings": [{"tags": ["malware:Emotet"]}]}, True, id="malware_tag"
        ),
        pytest.param(
            {"sightings": [{"tags": ["source:x", "actor:APT28"]}]},
            True,
            id="actor_tag",
        ),
        pytest.param(
            {"latest_sighting": {"tags": ["malware:Emotet"]}},
            True,
            id="tag_of_latest_sighting",
        ),
        pytest.param(
            {"sightings": [{"tags": ["type:c2", "source:x"]}]},
            False,
            id="other_tags",
        ),
        pytest.param(
            {"sightings": [{"tags": ["malware:", "actor:  "]}]},
            False,
            id="tags_without_name",
        ),
        pytest.param(
            {"sightings": [{"tags": None}, {"tags": [None, 42]}]},
            False,
            id="empty_or_invalid_tags",
        ),
        pytest.param({"sightings": None, "latest_sighting": None}, False, id="none"),
        pytest.param({}, False, id="no_sightings"),
    ],
)
def test_has_attribution(indicator, expected):
    assert has_attribution(indicator) is expected


@pytest.mark.parametrize(
    "indicator, expected",
    [
        pytest.param({"sightings": [{"tags": ["actor:APT28"]}]}, None, id="attributed"),
        pytest.param(
            {"sightings": [{"tags": ["type:c2"]}]},
            SKIP_REASON_NO_ATTRIBUTION,
            id="not_attributed",
        ),
    ],
)
def test_filter_skips_indicators_without_attribution(indicator, expected):
    indicator_filter = IndicatorFilter(exclude_types=[], require_attribution=True)

    assert indicator_filter.get_skip_reason(indicator) == expected


def test_filter_without_require_attribution_keeps_indicators_without_tags():
    indicator_filter = IndicatorFilter(exclude_types=[])

    assert indicator_filter.get_skip_reason({"sightings": []}) is None
