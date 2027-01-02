"""A mock of the ThreatMon External API alarm feed, for tests only (localhost).

It reproduces the behaviour seen on the live API:
    - `X-COMPANY-API-KEY`; a wrong key or an unknown `customerName` returns an
      empty 403; `blanket_403` reproduces the JSON "Access denied" outage.
    - `GET /v1/vulnerabilities/{page}`: 10 alarms per page, `{totalRecords, data}`.
    - `lastUpdateStartDate` alone: alarms changed at or after the date;
      with `afterAlarmCode`: alarms strictly after `(lastUpdateDate, alarmCode)`.
      Both order by `(lastUpdateDate, alarmCode)`.
    - The change index lags: an alarm changed at T is visible from T + `lag`,
      or from its `_visible_at` (out-of-order indexing, as seen live).
    - More than 10 requests in 10 seconds: 429 without `Retry-After`.
    - An unknown path returns an empty 401.
"""

from __future__ import annotations

import json
import re
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

PAGE_SIZE = 10


def stamp(value: datetime) -> str:
    """A date like the API writes it (variable fraction digits)."""
    text = value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f").rstrip("0")
    return (text.rstrip(".") if text.endswith(".") else text) + "Z"


def parse(value: str) -> datetime:
    text = value.replace("Z", "+00:00")
    text = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], text)
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class MockExternalApi:
    """The mock alarm store and its HTTP server thread."""

    def __init__(self, api_key: str = "test-external-key") -> None:
        """Build an empty API (call `start`)."""
        self.api_key = api_key
        self.customers = {"Sub Company"}
        self.alarms: dict[int, dict[str, Any]] = {}
        self.lag = timedelta(0)
        self.now_offset = timedelta(0)
        self.blanket_403 = False
        self.fail_next: list[int] = []  # answer the next requests with these
        self.redirect_to: str | None = None  # answer every request with a 302
        self.requests: list[dict[str, Any]] = []
        self._recent: deque[float] = deque()
        self._httpd: ThreadingHTTPServer | None = None

    @property
    def now(self) -> datetime:
        return datetime.now(timezone.utc) + self.now_offset

    @property
    def url(self) -> str:
        """The External API base URL (without /v1)."""
        assert self._httpd is not None
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}/api/threatmon/external"

    def put(self, alarm: dict[str, Any]) -> dict[str, Any]:
        """Create or replace an alarm (keyed by alarmCode)."""
        self.alarms[int(alarm["alarmCode"])] = alarm
        return alarm

    def update(
        self, code: int, changed_at: datetime | None = None, **fields: Any
    ) -> None:
        """Change an alarm: new values and a new `lastUpdateDate`."""
        self.alarms[code].update(fields)
        self.alarms[code]["lastUpdateDate"] = stamp(changed_at or self.now)

    def alarm_requests(self) -> list[dict[str, Any]]:
        return [r for r in self.requests if "/v1/vulnerabilities/" in r["path"]]

    def start(self) -> "MockExternalApi":
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:  # noqa: N802
                server._handle(self)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()

    def _send(
        self, handler: BaseHTTPRequestHandler, status: int, body: Any = None
    ) -> None:
        payload = b"" if body is None else json.dumps(body).encode()
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        parsed = urlparse(handler.path)
        query = {k: v[-1] for k, v in parse_qs(parsed.query).items()}
        self.requests.append(
            {"path": parsed.path, "query": query, "headers": dict(handler.headers)}
        )

        now = time.monotonic()
        while self._recent and now - self._recent[0] > 10:
            self._recent.popleft()
        self._recent.append(now)
        if len(self._recent) > 10:
            self._send(handler, 429, {"error": "Too Many Requests"})
            return
        if self.redirect_to:
            handler.send_response(302)
            handler.send_header("Location", self.redirect_to + parsed.path)
            handler.send_header("Content-Length", "0")
            handler.end_headers()
            return
        if self.fail_next:
            self._send(handler, self.fail_next.pop(0))
            return
        if self.blanket_403:
            self._send(
                handler,
                403,
                {"status": 403, "error": "Forbidden", "message": "Access denied"},
            )
            return
        if handler.headers.get("User-Agent", "").startswith("Python-urllib"):
            self._send(handler, 403, {"detail": "error code: 1010"})  # Cloudflare
            return
        if handler.headers.get("X-COMPANY-API-KEY") != self.api_key:
            self._send(handler, 403)
            return
        if "customerName" in query and query["customerName"] not in self.customers:
            self._send(handler, 403)
            return

        prefix = "/api/threatmon/external"
        path = parsed.path[len(prefix) :] if parsed.path.startswith(prefix) else None
        if path == "/v1/alarm/status":
            counts: dict[str, str] = {}
            for alarm in self.alarms.values():
                counts[alarm["status"]] = str(int(counts.get(alarm["status"], "0")) + 1)
            self._send(handler, 200, counts)
            return
        match = re.fullmatch(r"/v1/vulnerabilities/(-?\d+)", path or "")
        if not match:
            self._send(handler, 401)
            return
        page = int(match.group(1))
        if page < 0:
            self._send(handler, 500)
            return
        self._send(handler, 200, self._page(page, query))

    def _page(self, page: int, query: dict[str, str]) -> dict[str, Any]:
        visible_until = self.now - self.lag
        rows = [
            a
            for a in self.alarms.values()
            if parse(a.get("_visible_at") or a["lastUpdateDate"]) <= visible_until
        ]
        if "lastUpdateStartDate" in query:
            since = parse(query["lastUpdateStartDate"])
            if "afterAlarmCode" in query:
                after = int(query["afterAlarmCode"])
                rows = [
                    a
                    for a in rows
                    if (parse(a["lastUpdateDate"]), int(a["alarmCode"]))
                    > (since, after)
                ]
            else:
                rows = [a for a in rows if parse(a["lastUpdateDate"]) >= since]
            rows.sort(key=lambda a: (parse(a["lastUpdateDate"]), int(a["alarmCode"])))
        elif "afterAlarmCode" in query:
            rows = sorted(
                (a for a in rows if int(a["alarmCode"]) > int(query["afterAlarmCode"])),
                key=lambda a: int(a["alarmCode"]),
            )
        else:
            rows.sort(key=lambda a: int(a["alarmCode"]))
        return {
            "totalRecords": len(rows),
            "data": [
                {k: v for k, v in a.items() if not k.startswith("_")}
                for a in rows[page * PAGE_SIZE : (page + 1) * PAGE_SIZE]
            ],
        }


# --- Synthetic alarms (shapes seen on the live API, documentation values) ---------


def alarm(code: int, when: datetime, **fields: Any) -> dict[str, Any]:
    """A phishing alarm by default; override any field (`code` may be a string)."""
    number = int(code)
    base = {
        "alarmCode": code,
        "title": "Phishing Domain Detected",
        "alarmType": "Phishing Domain Detected",
        "category": "Brand Intelligence",
        "subCategory": "Phishing Monitoring",
        "description": "A domain impersonating your brand was detected.",
        "mitigation": "Request a takedown.",
        "source": "ThreatMon Engine",
        "severity": "High",
        "status": "Open",
        "alarmDate": stamp(when),
        "lastUpdateDate": stamp(when),
        "items": [
            [
                {"key": "Asset", "value": "example.com"},
                {"key": "Phishing Domain", "value": "examp1e-login.com"},
                {"key": "Phishing URL", "value": "https://examp1e-login.com/signin"},
            ]
        ],
        "details": [
            {
                "findingId": number * 10,
                "findingCode": number * 10 + 1,
                "Asset": "example.com",
                "Phishing Domain": "examp1e-login.com",
                "Phishing URL": "https://examp1e-login.com/signin",
            }
        ],
    }
    base.update(fields)
    return base


def breach_alarm(code: int, when: datetime) -> dict[str, Any]:
    """A combolist alarm: e-mails, passwords, login URLs."""
    rows = [
        {
            "findingId": code * 10 + i,
            "findingCode": code * 10 + i + 100,
            "E-Mail": f"user{i}@example.com",
            "Password": "Winter2026!",
            "URL": "https://vpn.example.com/login",
            "Source": "combolist",
            "Sharing Date": "23 Jan 2024",
        }
        for i in range(3)
    ]
    return alarm(
        code,
        when,
        title="StealerCombo Exposure Detected: User",
        alarmType="Account Breach Detected in Combolist",
        category="Dark Web Intelligence",
        subCategory="Breach Monitoring",
        severity="Low",
        items=[
            [
                {"key": k, "value": v}
                for k, v in row.items()
                if k not in ("findingId", "findingCode")
            ]
            for row in rows
        ],
        details=rows,
    )
