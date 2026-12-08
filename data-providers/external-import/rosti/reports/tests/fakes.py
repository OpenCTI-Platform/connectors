"""Fake ``requests.Session`` returning canned responses per route."""

from typing import Any

BASE_URL = "https://api.rosti.dev/v2"
NO_JSON = object()


class FakeResponse:
    def __init__(self, status_code: int = 200, body: Any = None) -> None:
        self.status_code = status_code
        self.body = body

    def json(self) -> Any:
        if self.body is NO_JSON:
            raise ValueError("not JSON")
        return self.body


def page(data: list[dict[str, Any]], next_cursor: str | None = None) -> FakeResponse:
    meta: dict[str, Any] = {"paginated": True, "count": len(data), "has_more": next_cursor is not None}
    if next_cursor is not None:
        meta["next_cursor"] = next_cursor
    return FakeResponse(200, {"data": data, "meta": meta})


def reports_page(ids: list[str], next_cursor: str | None = None) -> FakeResponse:
    return page([{"id": report_id, "title": f"report {report_id}"} for report_id in ids], next_cursor)


def problem(status: int, detail: str = "boom") -> FakeResponse:
    return FakeResponse(status, {"title": "Error", "status": status, "detail": detail})


class FakeSession:
    """Returns the responses given for each path, in order, and records the calls.

    A route given a single response returns it on every call."""

    def __init__(self, routes: dict[str, FakeResponse | list[FakeResponse]] | None = None) -> None:
        self.routes = dict(routes or {})
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def get(self, url: str, params: dict[str, Any] | None = None, timeout: float | None = None) -> FakeResponse:
        path = url.removeprefix(BASE_URL)
        self.calls.append((path, dict(params or {})))
        response = self.routes[path]
        if isinstance(response, list):
            return response.pop(0)
        return response
