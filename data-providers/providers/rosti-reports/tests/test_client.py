from typing import Any

import pytest

from rosti_reports.client import RostiAPIError, RostiReportsClient
from tests.fakes import BASE_URL, NO_JSON, FakeResponse, FakeSession, page, problem, reports_page


def client(session: FakeSession) -> RostiReportsClient:
    return RostiReportsClient(session, BASE_URL + "/")


def test_list_reports_returns_ids_and_next_cursor() -> None:
    session = FakeSession({"/reports": reports_page(["a", "b"], next_cursor="token")})

    result = client(session).list_reports("2026-12-01T00:00:00Z", "date", 2, None)

    assert result.ids == ["a", "b"]
    assert result.next_cursor == "token"
    assert session.calls == [
        ("/reports", {"timestamp": "2026-12-01T00:00:00Z", "sort": "date", "limit": 2})
    ]


def test_list_reports_sends_the_cursor_and_ends_on_the_last_page() -> None:
    session = FakeSession({"/reports": reports_page(["c"])})

    result = client(session).list_reports("t", "date", 2, "token")

    assert result.next_cursor is None
    assert session.calls[0][1]["cursor"] == "token"


def test_error_status_raises_with_message() -> None:
    session = FakeSession({"/reports": problem(500, "boom")})

    with pytest.raises(RostiAPIError) as error:
        client(session).list_reports("t", "date", 2, None)

    assert error.value.status_code == 500
    assert "boom" in str(error.value)


@pytest.mark.parametrize(
    "body",
    [
        NO_JSON,
        None,
        {},
        {"detail": None, "errors": None},
        {"errors": {"message": "not a list"}},
        {"errors": ["not a dict"]},
        ["not a dict"],
    ],
)
def test_error_without_usable_message_still_raises(body: Any) -> None:
    session = FakeSession({"/reports": FakeResponse(401, body)})

    with pytest.raises(RostiAPIError) as error:
        client(session).list_reports("t", "date", 2, None)

    assert error.value.status_code == 401


def test_error_message_from_the_errors_list() -> None:
    session = FakeSession({"/reports": FakeResponse(401, {"errors": [{"message": "Invalid API key provided."}]})})

    with pytest.raises(RostiAPIError, match="Invalid API key"):
        client(session).list_reports("t", "date", 2, None)


@pytest.mark.parametrize(
    "body",
    [
        {"data": [{"id": "a"}]},  # no meta
        {"data": [{"id": "a"}], "meta": {"count": 1}},  # no has_more
        {"data": [{"id": "a"}], "meta": {"has_more": True}},  # no next_cursor
        {"data": [{"id": "a"}], "meta": {"has_more": True, "next_cursor": ""}},
    ],
)
def test_missing_pagination_data_raises(body: dict[str, Any]) -> None:
    session = FakeSession({"/reports": FakeResponse(200, body)})

    with pytest.raises(RostiAPIError):
        client(session).list_reports("t", "date", 2, None)


@pytest.mark.parametrize(
    "body",
    [NO_JSON, ["not an object"], {"data": "not a list", "meta": {"has_more": False}}, {"data": [{"title": "no id"}], "meta": {"has_more": False}}],
)
def test_unexpected_payload_raises(body: Any) -> None:
    session = FakeSession({"/reports": FakeResponse(200, body)})

    with pytest.raises(RostiAPIError):
        client(session).list_reports("t", "date", 2, None)


def test_network_error_raises() -> None:
    import requests

    class BrokenSession(FakeSession):
        def get(self, url: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> FakeResponse:
            raise requests.ConnectionError("unreachable")

    with pytest.raises(RostiAPIError, match="unreachable") as error:
        client(BrokenSession()).list_reports("t", "date", 2, None)

    assert error.value.status_code is None


def test_get_report_returns_the_record() -> None:
    session = FakeSession({"/reports/a": FakeResponse(200, {"id": "a", "title": "A"})})

    record = client(session).get_report("a")

    assert record == {"id": "a", "title": "A"}
    assert session.calls == [("/reports/a", {"mitre_ids": "true", "cve": "true", "notes": "true"})]


def test_get_report_unknown_id_raises() -> None:
    session = FakeSession({"/reports/zzz": problem(404, "The report with id 'zzz' was not found.")})

    with pytest.raises(RostiAPIError, match="not found") as error:
        client(session).get_report("zzz")

    assert error.value.status_code == 404


def test_list_report_iocs_returns_records_and_next_cursor() -> None:
    session = FakeSession({"/reports/a/iocs": page([{"id": "i1", "type": "ip", "value": "192.0.2.1"}], "next")})

    result = client(session).list_report_iocs("a", 1000, None)

    assert result.records == [{"id": "i1", "type": "ip", "value": "192.0.2.1"}]
    assert result.next_cursor == "next"
    assert session.calls == [("/reports/a/iocs", {"limit": 1000})]


def test_get_report_yara_rules_returns_rules() -> None:
    rule = {"id": "y1", "name": "R", "rule": "rule R { condition: true }"}
    session = FakeSession({"/reports/a/yara-rules": FakeResponse(200, {"data": [rule], "meta": {"paginated": False, "count": 1}})})

    assert client(session).get_report_yara_rules("a") == [rule]


def test_get_report_yara_rules_error_raises() -> None:
    session = FakeSession({"/reports/a/yara-rules": problem(403, "denied")})

    with pytest.raises(RostiAPIError) as error:
        client(session).get_report_yara_rules("a")

    assert error.value.status_code == 403
