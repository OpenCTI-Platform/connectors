from datetime import UTC, datetime, timedelta, timezone
from importlib.metadata import entry_points
from typing import Any

import pytest
from stix2 import Bundle
from pydantic import ValidationError

from rosti_reports.client import RostiAPIError, RostiReportsClient
from rosti_reports.models import RostiReport
from rosti_reports.provider import POLL_OVERLAP, RostiReportsDataProvider
from rosti_reports.settings import RostiReportsSettings
from tests.fakes import BASE_URL, FakeResponse, FakeSession, page, problem, reports_page

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
CURSOR = datetime(2026, 12, 1, tzinfo=UTC)
RECORD: dict[str, Any] = {
    "id": "a",
    "title": "A report",
    "last_updated": "2026-12-02T10:00:00Z",
    "count": {"iocs": 3, "yara_rules": 1, "mitre_ids": 0},
}
IOC_1 = {"id": "i1", "type": "ip", "value": "192.0.2.1"}
IOC_2 = {"id": "i2", "type": "domain", "value": "example.com"}
IOC_3 = {"id": "i3", "type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"}
YARA = {"id": "y1", "name": "R", "rule": "rule R { condition: true }"}


def provider(session: FakeSession, start_date: datetime | None = None) -> RostiReportsDataProvider:
    return RostiReportsDataProvider(
        client=RostiReportsClient(session, BASE_URL), start_date=start_date, now=lambda: NOW
    )


def report_calls(session: FakeSession) -> list[dict[str, Any]]:
    return [params for path, params in session.calls if path == "/reports"]


def yara_page(rules: list[dict[str, Any]]) -> FakeResponse:
    return FakeResponse(200, {"data": rules, "meta": {"paginated": False, "count": len(rules)}})


# --- poll_new_ids


def test_poll_one_page() -> None:
    session = FakeSession({"/reports": [reports_page(["a", "b", "c"])]})

    result = provider(session).poll_new_ids(CURSOR)

    assert result.ids == ["a", "b", "c"]
    assert report_calls(session) == [
        {"timestamp": "2026-12-01T00:00:00Z", "sort": "date", "limit": 1000}
    ]


def test_poll_reads_every_page() -> None:
    session = FakeSession(
        {"/reports": [reports_page(["a", "b"], "t1"), reports_page(["c", "d"], "t2"), reports_page(["e"])]}
    )

    result = provider(session).poll_new_ids(CURSOR)

    assert result.ids == ["a", "b", "c", "d", "e"]
    assert [params.get("cursor") for params in report_calls(session)] == [None, "t1", "t2"]


def test_poll_returns_duplicate_ids_once() -> None:
    session = FakeSession({"/reports": [reports_page(["a", "b"], "t1"), reports_page(["b", "d"])]})

    result = provider(session).poll_new_ids(CURSOR)

    assert result.ids == ["a", "b", "d"]


def test_poll_stops_on_an_empty_page() -> None:
    session = FakeSession({"/reports": [reports_page(["a"], "t1"), reports_page([], "t2")]})

    assert provider(session).poll_new_ids(CURSOR).ids == ["a"]
    assert len(report_calls(session)) == 2


def test_poll_error_on_second_page_raises() -> None:
    session = FakeSession({"/reports": [reports_page(["a", "b"], "t1"), problem(500)]})

    with pytest.raises(RostiAPIError):
        provider(session).poll_new_ids(CURSOR)


def test_next_cursor_is_poll_start_minus_overlap() -> None:
    session = FakeSession({"/reports": [reports_page([])]})

    result = provider(session).poll_new_ids(CURSOR)

    assert result.ids == []
    assert result.next_cursor == NOW - POLL_OVERLAP


def test_cursor_in_another_time_zone_is_sent_in_utc() -> None:
    session = FakeSession({"/reports": [reports_page([])]})
    cursor = datetime(2026, 12, 1, 4, 0, tzinfo=timezone(timedelta(hours=2)))

    provider(session).poll_new_ids(cursor)

    assert report_calls(session)[0]["timestamp"] == "2026-12-01T02:00:00Z"


def test_first_run_uses_the_configured_start_date() -> None:
    session = FakeSession({"/reports": [reports_page([])]})

    provider(session, start_date=datetime(2026, 6, 1)).poll_new_ids(None)  # no time zone: UTC

    assert report_calls(session)[0]["timestamp"] == "2026-06-01T00:00:00Z"


def test_first_run_without_start_date_looks_back_30_days() -> None:
    session = FakeSession({"/reports": [reports_page([])]})

    provider(session).poll_new_ids(None)

    assert report_calls(session)[0]["timestamp"] == "2026-11-08T12:00:00Z"


# --- extract


def test_extract_known_report() -> None:
    session = FakeSession(
        {
            "/reports/a": FakeResponse(200, RECORD),
            "/reports/a/iocs": [page([IOC_1, IOC_2], "next"), page([IOC_3])],
            "/reports/a/yara-rules": yara_page([YARA]),
        }
    )

    report = provider(session).extract("a")

    assert report.id == "a"
    assert report.title == "A report"
    assert [ioc.id for ioc in report.iocs] == ["i1", "i2", "i3"]
    assert [rule.name for rule in report.yara_rules] == ["R"]
    assert [params.get("cursor") for path, params in session.calls if path == "/reports/a/iocs"] == [None, "next"]


def test_extract_skips_enrichments_the_report_does_not_count() -> None:
    record = {**RECORD, "count": {"iocs": 0, "yara_rules": 0, "mitre_ids": 0}}
    session = FakeSession({"/reports/a": FakeResponse(200, record)})

    report = provider(session).extract("a")

    assert report.iocs == [] and report.yara_rules == []
    assert [path for path, _ in session.calls] == ["/reports/a"]


def test_extract_skips_yara_rules_hidden_by_a_note() -> None:
    record = {**RECORD, "count": {"iocs": 0, "yara_rules": 1}, "notes": [{"action": "hide_yara"}]}
    session = FakeSession({"/reports/a": FakeResponse(200, record)})

    assert provider(session).extract("a").yara_rules == []
    assert [path for path, _ in session.calls] == ["/reports/a"]


def test_extract_unknown_report_raises() -> None:
    session = FakeSession({"/reports/zzz": problem(404, "not found")})

    with pytest.raises(RostiAPIError):
        provider(session).extract("zzz")


@pytest.mark.parametrize("failing", ["/reports/a/iocs", "/reports/a/yara-rules"])
def test_extract_enrichment_error_raises(failing: str) -> None:
    # The connector treats neither enrichment as optional: any error, a
    # permission-denied answer included, fails the extract.
    routes: dict[str, Any] = {
        "/reports/a": FakeResponse(200, RECORD),
        "/reports/a/iocs": page([IOC_1]),
        "/reports/a/yara-rules": yara_page([YARA]),
    }
    routes[failing] = problem(403, "denied")

    with pytest.raises(RostiAPIError):
        provider(FakeSession(routes)).extract("a")


def test_extract_ioc_error_on_a_later_page_raises() -> None:
    session = FakeSession(
        {"/reports/a": FakeResponse(200, RECORD), "/reports/a/iocs": [page([IOC_1], "next"), problem(500)]}
    )

    with pytest.raises(RostiAPIError):
        provider(session).extract("a")


def test_extract_invalid_record_raises() -> None:
    session = FakeSession({"/reports/a": FakeResponse(200, {"id": "a", "last_updated": "2026-12-02T10:00:00Z"})})

    with pytest.raises(ValidationError):
        provider(session).extract("a")


def test_extract_invalid_ioc_raises() -> None:
    session = FakeSession(
        {
            "/reports/a": FakeResponse(200, {**RECORD, "count": {"iocs": 1}}),
            "/reports/a/iocs": page([{"id": "i1", "type": "ip"}]),  # no value
        }
    )

    with pytest.raises(ValidationError):
        provider(session).extract("a")


# --- construction and transform


def test_get_settings_type() -> None:
    assert RostiReportsDataProvider.get_settings_type() is RostiReportsSettings


def test_entry_point() -> None:
    [entry] = entry_points(group="stix_data_providers", name="rosti-reports")

    assert entry.load() is RostiReportsDataProvider


def test_from_settings() -> None:
    settings = RostiReportsSettings(
        api_key="a-key", reports_start_date=datetime(2026, 1, 1, tzinfo=UTC)
    )

    built = RostiReportsDataProvider.from_settings(settings)

    assert isinstance(built.client, RostiReportsClient)
    assert built.client.base_url == "https://api.rosti.dev/v2"
    assert built.client.session.headers["X-API-Key"] == "a-key"
    assert built.start_date == datetime(2026, 1, 1, tzinfo=UTC)


def test_transform_gives_a_bundle() -> None:
    record = RostiReport.model_validate(RECORD)

    bundle = provider(FakeSession()).transform(record)

    assert isinstance(bundle, Bundle)
    assert [obj["type"] for obj in bundle["objects"]] == ["report"]


def test_name_names_the_source_and_the_stream() -> None:
    assert provider(FakeSession()).name == "Rösti reports"
