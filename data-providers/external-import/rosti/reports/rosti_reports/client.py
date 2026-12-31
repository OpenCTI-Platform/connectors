"""Thin wrapper over a ``requests`` session, for the Rösti API v2 report endpoints.

Each method turns a response into plain data, or raises RostiAPIError. Errors
are RFC 9457 problems: ``{"type", "title", "status", "detail", "errors": [{"message"}]}``.
Lists are ``{"data": [...], "meta": {...}}``; paginated lists carry
``meta.has_more`` and ``meta.next_cursor``, an opaque token.
"""

from dataclasses import dataclass
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

USER_AGENT = "opencti-data-provider-rosti/0.1.0"
TIMEOUT_SECONDS = 60
# Transient answers retried by the session before the client raises; the
# Retry-After header is honoured.
RETRY = Retry(
    total=3,
    backoff_factor=2.0,
    status_forcelist=(429, 500, 502, 503, 504),
    allowed_methods=frozenset({"GET"}),
    respect_retry_after_header=True,
    raise_on_status=False,
)


class RostiAPIError(Exception):
    """Rösti answered with an error status or an unexpected payload, or did not answer."""

    def __init__(self, operation: str, status_code: int | None, message: str) -> None:
        super().__init__(f"{operation} failed (status {status_code}): {message}")
        self.operation = operation
        self.status_code = status_code
        self.message = message


@dataclass(frozen=True)
class IdsPage:
    """Ids of one page of reports, and the token of the next page (None on the last)."""

    ids: list[str]
    next_cursor: str | None


@dataclass(frozen=True)
class RecordsPage:
    """Records of one page, and the token of the next page (None on the last)."""

    records: list[dict[str, Any]]
    next_cursor: str | None


def _error_message(body: Any) -> str:
    """Message of an RFC 9457 problem; its shape is not relied upon."""
    if isinstance(body, dict):
        for key in ("detail", "title"):
            if isinstance(body.get(key), str) and body[key]:
                return str(body[key])
        errors = body.get("errors")
        if isinstance(errors, list) and errors:
            first = errors[0]
            if isinstance(first, dict) and first.get("message"):
                return str(first["message"])
    return "no error message returned by Rösti"


def _json(response: Any) -> Any:
    try:
        return response.json()
    except ValueError:
        return None


def _body(operation: str, response: Any) -> dict[str, Any]:
    """Return the JSON object of a successful response, or raise."""
    status_code = getattr(response, "status_code", None)
    body = _json(response)
    if not isinstance(status_code, int) or status_code >= 400:
        raise RostiAPIError(operation, status_code, _error_message(body))
    if not isinstance(body, dict):
        raise RostiAPIError(operation, status_code, "response body is not a JSON object")
    return body


def _data(operation: str, body: dict[str, Any]) -> list[dict[str, Any]]:
    data = body.get("data")
    if data is None:
        return []
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise RostiAPIError(operation, 200, "data is not a list of objects")
    return data


def _next_cursor(operation: str, body: dict[str, Any]) -> str | None:
    """Token of the next page, None on the last page; raise when meta is unusable."""
    meta = body.get("meta")
    if not isinstance(meta, dict) or not isinstance(meta.get("has_more"), bool):
        raise RostiAPIError(operation, 200, "meta.has_more is missing")
    if not meta["has_more"]:
        return None
    next_cursor = meta.get("next_cursor")
    if not isinstance(next_cursor, str) or not next_cursor:
        raise RostiAPIError(operation, 200, "meta.has_more is true but meta.next_cursor is missing")
    return next_cursor


class RostiReportsClient:
    def __init__(self, session: Any, base_url: str) -> None:
        """``session`` is a ``requests.Session`` carrying the API key, or a fake in unit tests.

        Its responses are checked by ``_body``."""
        self.session = session
        self.base_url = base_url.rstrip("/")

    @classmethod
    def connect(cls, api_key: str, base_url: str) -> "RostiReportsClient":
        """Client sending the API key in the ``X-API-Key`` header, with retries on transient errors."""
        session = requests.Session()
        session.headers.update({"X-API-Key": api_key, "User-Agent": USER_AGENT})
        session.mount("https://", HTTPAdapter(max_retries=RETRY))
        session.mount("http://", HTTPAdapter(max_retries=RETRY))
        return cls(session, base_url)

    def _get(self, operation: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        try:
            response = self.session.get(
                f"{self.base_url}{path}", params=params, timeout=TIMEOUT_SECONDS
            )
        except requests.RequestException as error:
            raise RostiAPIError(operation, None, str(error)) from error
        return _body(operation, response)

    def list_reports(
        self, timestamp: str, sort: str, limit: int, cursor: str | None
    ) -> IdsPage:
        """One page of the ids of the reports created or updated after ``timestamp`` (GET /reports)."""
        operation = "ListReports"
        params: dict[str, Any] = {"timestamp": timestamp, "sort": sort, "limit": limit}
        if cursor:
            params["cursor"] = cursor
        body = self._get(operation, "/reports", params)
        ids = []
        for report in _data(operation, body):
            report_id = report.get("id")
            if not isinstance(report_id, str) or not report_id:
                raise RostiAPIError(operation, 200, "a report has no id")
            ids.append(report_id)
        return IdsPage(ids=ids, next_cursor=_next_cursor(operation, body))

    def get_report(self, report_id: str) -> dict[str, Any]:
        """Details of one report with its MITRE ids, CVEs and notes (GET /reports/{id}); raise when unknown."""
        return self._get(
            "GetReport",
            f"/reports/{report_id}",
            {"mitre_ids": "true", "cve": "true", "notes": "true"},
        )

    def list_report_iocs(self, report_id: str, limit: int, cursor: str | None) -> RecordsPage:
        """One page of the IOCs of one report (GET /reports/{id}/iocs)."""
        operation = "ListReportIOCs"
        params: dict[str, Any] = {"limit": limit}
        if cursor:
            params["cursor"] = cursor
        body = self._get(operation, f"/reports/{report_id}/iocs", params)
        return RecordsPage(records=_data(operation, body), next_cursor=_next_cursor(operation, body))

    def get_report_yara_rules(self, report_id: str) -> list[dict[str, Any]]:
        """YARA rules of one report (GET /reports/{id}/yara-rules, not paginated)."""
        operation = "GetReportYaraRules"
        return _data(operation, self._get(operation, f"/reports/{report_id}/yara-rules"))
