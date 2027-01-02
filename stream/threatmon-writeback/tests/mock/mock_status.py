"""A mock of the ThreatMon status update endpoint, for tests only (localhost).

It reproduces the behaviour seen on the live API (December 2026):
    - `X-COMPANY-API-KEY`; a wrong key or an unknown `customerName` returns an
      empty 403; Python's default user agents get the Cloudflare 403 1010.
    - `PATCH /v1/incident/status {alarmIds, status, remarks}`: the status is
      validated first (400 listing the allowed values); each code lands in
      `updated`, `skipped` (same status already) or `notFound` (unknown or not
      visible); none found returns 404 `{message, notFound}`.
    - More than 10 requests in 10 seconds: 429 without `Retry-After`.
    - `fail_next`: answer the next requests with these status codes (outages);
      `drop_next`: close the connection without answering.
    - `empty_ok`: answer a success with an empty 200, like older servers.
    - `raw_ok`: answer the next request with a 200 carrying these bytes (a
      malformed or unacknowledged success).
    - `delay`: answer every request this many seconds late (a hanging server).
"""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

ALLOWED = ["Open", "In Progress", "Ignore", "Resolved", "False Positive"]
PREFIX = "/api/threatmon/external"


class MockStatusApi:
    """The mock alarm statuses and their HTTP server thread."""

    def __init__(self, api_key: str = "test-external-key") -> None:
        self.api_key = api_key
        self.customers = {"Sub Company"}
        self.alarms: dict[int, str] = {}
        self.history: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []
        self.fail_next: list[int] = []
        self.drop_next = 0
        self.empty_ok = False
        self.raw_ok: bytes | None = None
        self.delay = 0.0
        self._recent: deque[float] = deque()
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None

    @property
    def url(self) -> str:
        assert self._httpd is not None
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}{PREFIX}"

    def start(self, host: str = "127.0.0.1", port: int = 0) -> "MockStatusApi":
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def do_PATCH(self) -> None:  # noqa: N802
                server._handle(self)

            def do_GET(self) -> None:  # noqa: N802
                server._send(self, 401)

        self._httpd = ThreadingHTTPServer((host, port), Handler)
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()

    def _send(self, handler: BaseHTTPRequestHandler, status: int, body: Any = None):
        payload = b"" if body is None else json.dumps(body).encode()
        handler.send_response(status)
        if 300 <= status < 400:
            handler.send_header("Location", "http://127.0.0.1:9/elsewhere")
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        parsed = urlparse(handler.path)
        query = {k: v[-1] for k, v in parse_qs(parsed.query).items()}
        length = int(handler.headers.get("Content-Length") or 0)
        raw = handler.rfile.read(length) if length else b""
        try:
            body = json.loads(raw) if raw else {}
        except ValueError:
            body = None
        if self.delay:
            time.sleep(self.delay)
        with self._lock:
            self.requests.append(
                {
                    "path": parsed.path,
                    "query": query,
                    "headers": dict(handler.headers),
                    "body": body,
                }
            )
            if self.drop_next:
                self.drop_next -= 1
                handler.close_connection = True  # no answer at all
                return
            if self.fail_next:
                self._send(handler, self.fail_next.pop(0))
                return
            if self.raw_ok is not None:
                payload, self.raw_ok = self.raw_ok, None
                handler.send_response(200)
                handler.send_header("Content-Length", str(len(payload)))
                handler.end_headers()
                handler.wfile.write(payload)
                return
            now = time.monotonic()
            while self._recent and now - self._recent[0] > 10:
                self._recent.popleft()
            self._recent.append(now)
            if len(self._recent) > 10:
                self._send(handler, 429, {"error": "Too Many Requests"})
                return
            self._answer(handler, parsed.path, query, body)

    def _answer(self, handler, path: str, query: dict[str, str], body: Any) -> None:
        if handler.headers.get("User-Agent", "").startswith("Python-urllib"):
            self._send(handler, 403, {"detail": "error code: 1010"})
            return
        if handler.headers.get("X-COMPANY-API-KEY") != self.api_key:
            self._send(handler, 403)
            return
        if "customerName" in query and query["customerName"] not in self.customers:
            self._send(handler, 403)
            return
        if path != PREFIX + "/v1/incident/status":
            self._send(handler, 401)
            return
        if not isinstance(body, dict):
            self._send(handler, 400, {"error": "Bad Request"})
            return
        ids = [i for i in body.get("alarmIds") or [] if i is not None]
        if not ids:
            self._send(
                handler,
                400,
                {
                    "error": "Bad Request",
                    "message": "Either alarmIds or filters is required",
                },
            )
            return
        status = body.get("status")
        if not status:
            self._send(
                handler, 400, {"error": "Bad Request", "message": "status is required"}
            )
            return
        if status not in ALLOWED:
            self._send(
                handler,
                400,
                {
                    "error": "Bad Request",
                    "message": f"Invalid status: {status}. Allowed: "
                    + ", ".join(ALLOWED),
                },
            )
            return
        updated, skipped, not_found = [], [], []
        for code in dict.fromkeys(ids):
            if code not in self.alarms:
                not_found.append(code)
            elif self.alarms[code] == status:
                skipped.append(code)
            else:
                self.alarms[code] = status
                self.history.append(
                    {"code": code, "status": status, "remarks": body.get("remarks")}
                )
                updated.append(code)
        if not updated and not skipped:
            self._send(
                handler,
                404,
                {
                    "error": "Not Found",
                    "message": "None of the given alarmIds were found",
                    "notFound": not_found,
                },
            )
            return
        if self.empty_ok:
            self._send(handler, 200)
            return
        self._send(
            handler,
            200,
            {
                "matchedCount": len(updated) + len(skipped),
                "updatedCount": len(updated),
                "skippedCount": len(skipped),
                "dryRun": False,
                "updated": updated,
                "skipped": skipped,
                "notFound": not_found,
            },
        )
