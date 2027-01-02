"""A mock of the ThreatMon TAXII 2.1 server, for tests only (localhost).

It reproduces the behaviour seen on the live server:
    - Basic authentication; a wrong key returns 401 with a Turkish detail.
    - `added_after` must be `%Y-%m-%dT%H:%M:%S.%fZ` (400 otherwise); the bound
      is inclusive and compares with the time the server added the object,
      not with the object timestamps (which can be ahead of the server clock).
    - Pages are capped at 500 objects, newest first, with `more`/`next`;
      `next` is an opaque base64 JSON cursor.
    - Unknown collection: 404 `{"detail": "Collection not found"}`.
    - The HTTP `Date` header carries the server time (settable by the tests).

Tests can inject failures per collection (`fail_collections`), reject cursors
(`reject_next`), and add objects between runs (`add`).
"""

from __future__ import annotations

import base64
import json
import threading
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

TAXII_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
MAX_PAGE = 500

COLLECTIONS = {
    "91a7b528-80eb-42ed-a74d-c6fbd5a26116": "All Threat Indicators",
    "f438912e-d4a2-46cd-9c95-a36d62a07ef9": "IP Address Indicators",
    "f438912e-d367-43cd-1295-l98d62a07ef9": "IP Address Indicators with Ports",
    "e8832f1d-938e-4033-bafa-90ed74ec305d": "URL Indicators",
    "2d9083b6-7662-467a-852f-df25f739227f": "Domain Name Indicators",
    "c51fc32b-7eee-4ac4-9a61-feb151a1c99e": "File Hash Indicators",
    "3f6872bf-f561-4b6a-9eb3-d6fe71d109a1": "C2 Server Indicators",
}
ALL = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"


class MockTaxiiServer:
    """The mock server state and its HTTP server thread."""

    def __init__(self, api_key: str = "test-ioc-key") -> None:
        """Build an empty server (call `start`)."""
        self.api_key = api_key
        # Server clock (HTTP `Date`); tests move it forward between runs.
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        # collection id -> list of (date_added, object)
        self.objects: dict[str, list[tuple[datetime, dict[str, Any]]]] = {
            cid: [] for cid in COLLECTIONS
        }
        self.requests: list[dict[str, Any]] = []
        self.fail_collections: dict[str, int] = {}  # collection id -> status
        # Collections whose requests are answered by closing the connection.
        self.drop_collections: set[str] = set()
        self.reject_next = False
        self._httpd: ThreadingHTTPServer | None = None

    # --- test helpers ---------------------------------------------------------

    def add(
        self,
        collection_id: str,
        stix_object: dict[str, Any],
        added: datetime | None = None,
    ) -> None:
        """Publish an object in a collection, added at `added` (server time)."""
        self.objects[collection_id].append((added or self.now, stix_object))

    @property
    def url(self) -> str:
        """The TAXII API root."""
        assert self._httpd is not None
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}/taxii/"

    def object_requests(self, collection_id: str | None = None) -> list[dict[str, Any]]:
        """The `objects` requests received (optionally for one collection)."""
        return [
            r
            for r in self.requests
            if r["path"].endswith("/objects/")
            and (collection_id is None or f"/{collection_id}/" in r["path"])
        ]

    def start(self) -> "MockTaxiiServer":
        """Start serving on 127.0.0.1 (random port)."""
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:  # keep test output clean
                pass

            def date_time_string(self, timestamp: Any = None) -> str:
                # The only `Date` header is the mock server clock: the default
                # one (real clock) made the cursor tests flaky.
                return format_datetime(server.now, usegmt=True)

            def do_GET(self) -> None:  # noqa: N802 (http.server API)
                server._handle(self)

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        """Stop the server."""
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()

    # --- HTTP -------------------------------------------------------------------

    def _send(
        self, handler: BaseHTTPRequestHandler, status: int, body: dict[str, Any]
    ) -> None:
        payload = json.dumps(body).encode()
        handler.send_response(status)
        content_type = TAXII_MEDIA_TYPE if status == 200 else "application/json"
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(payload)))
        handler.end_headers()
        handler.wfile.write(payload)

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        parsed = urlparse(handler.path)
        query = {key: values[-1] for key, values in parse_qs(parsed.query).items()}
        self.requests.append(
            {
                "path": parsed.path,
                "query": query,
                "headers": dict(handler.headers),
            }
        )
        auth = handler.headers.get("Authorization") or ""
        if not auth.startswith("Basic ") or not _password_matches(auth, self.api_key):
            self._send(handler, 401, {"detail": "Geçersiz kimlik bilgileri"})
            return
        if handler.headers.get("User-Agent", "").startswith("Python-urllib"):
            self._send(handler, 403, {"detail": "error code: 1010"})
            return

        path = parsed.path
        if path in ("/taxii2/", "/taxii2"):
            self._send(
                handler,
                200,
                {"title": "Threatmon TAXII 2.1 Server", "api_roots": ["/taxii/"]},
            )
        elif path == "/taxii/collections/":
            self._send(
                handler,
                200,
                {
                    "collections": [
                        {
                            "id": cid,
                            "title": title,
                            "can_read": True,
                            "can_write": False,
                        }
                        for cid, title in COLLECTIONS.items()
                    ]
                },
            )
        elif path.startswith("/taxii/collections/") and path.endswith("/objects/"):
            self._objects(handler, path.split("/")[3], query)
        else:
            self._send(handler, 404, {"detail": "Not Found"})

    def _objects(
        self, handler: BaseHTTPRequestHandler, collection_id: str, query: dict[str, str]
    ) -> None:
        if collection_id not in self.objects:
            self._send(handler, 404, {"detail": "Collection not found"})
            return
        if collection_id in self.drop_collections:
            handler.close_connection = True  # no answer: a network error
            return
        if collection_id in self.fail_collections:
            self._send(
                handler,
                self.fail_collections[collection_id],
                {"detail": "Internal Server Error"},
            )
            return
        try:
            limit = min(int(query.get("limit", "100")), MAX_PAGE)
        except ValueError:
            limit = 100
        added_after = None
        if "added_after" in query:
            try:
                added_after = datetime.strptime(
                    query["added_after"], TAXII_TIME_FORMAT
                ).replace(tzinfo=timezone.utc)
            except ValueError:
                self._send(
                    handler,
                    400,
                    {
                        "detail": "Invalid added_after timestamp format. Expected ISO 8601."
                    },
                )
                return
        offset = 0
        if query.get("next"):
            if self.reject_next:
                self._send(handler, 400, {"detail": "Invalid next cursor"})
                return
            try:
                cursor = json.loads(base64.b64decode(query["next"]))
                offset = int(cursor["o"])
            except (ValueError, KeyError, TypeError):
                self._send(handler, 400, {"detail": "Invalid next cursor"})
                return
        rows = [
            (added, obj)
            for added, obj in self.objects[collection_id]
            if added <= self.now and (added_after is None or added >= added_after)
        ]
        rows.sort(key=lambda row: row[0], reverse=True)  # newest first
        page = rows[offset : offset + limit]
        more = offset + limit < len(rows)
        body: dict[str, Any] = {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000000",
            "objects": [obj for _, obj in page],
            "more": more,
            "next": (
                base64.b64encode(
                    json.dumps(
                        {"o": offset + limit, "aa": query.get("added_after")}
                    ).encode()
                ).decode()
                if more
                else None
            ),
        }
        self._send(handler, 200, body)


def _password_matches(auth: str, api_key: str) -> bool:
    try:
        decoded = base64.b64decode(auth.split(" ", 1)[1]).decode()
    except (ValueError, IndexError):
        return False
    return decoded.split(":", 1)[-1] == api_key


# --- Synthetic ThreatMon objects (the shapes seen on the live server) -------------

AMBER = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
GREEN = "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da"


def stix_time(value: datetime) -> str:
    """A STIX timestamp like the server writes it."""
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def indicator(
    pattern: str,
    name: str,
    created: datetime,
    *,
    uid: str = "00000000-0000-5000-8000-000000000001",
    valid_until: datetime | None = None,
    marking: str = AMBER,
    **threatmon: Any,
) -> dict[str, Any]:
    """A ThreatMon STIX indicator with `x_threatmon_*` properties."""
    obj: dict[str, Any] = {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uid}",
        "created": stix_time(created),
        "modified": stix_time(created),
        "name": name,
        "indicator_types": ["malicious-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "pattern_version": "2.1",
        "valid_from": stix_time(created),
        "labels": threatmon.pop("labels", ["Malware"]),
        "confidence": 80,
        "object_marking_refs": [marking],
    }
    if valid_until:
        obj["valid_until"] = stix_time(valid_until)
    defaults = {
        "x_threatmon_score": 48,
        "x_threatmon_severity": "medium",
        "x_threatmon_confidence_level": "strong",
        "x_threatmon_status": "active",
        "x_threatmon_source": ["ThreatMon ThreatVisor"],
        "x_threatmon_categories": ["Botnet/Malware"],
        "x_threatmon_last_seen": created.isoformat(),
    }
    for key, value in {
        **defaults,
        **{f"x_threatmon_{k}": v for k, v in threatmon.items()},
    }.items():
        if value is not None:
            obj[key] = value
    return obj


def ip_indicator(ip: str, created: datetime, **kwargs: Any) -> dict[str, Any]:
    """An IPv4 indicator (valid 30 days, like the live server)."""
    kwargs.setdefault("valid_until", created + timedelta(days=30))
    return indicator(f"[ipv4-addr:value = '{ip}']", ip, created, **kwargs)


def hash_indicator(sha256: str, created: datetime, **kwargs: Any) -> dict[str, Any]:
    """A SHA-256 indicator (no `valid_until`, like most live hashes)."""
    kwargs.setdefault("severity", "critical")
    kwargs.setdefault("score", 100)
    kwargs.setdefault("confidence_level", "validated")
    return indicator(f"[file:hashes.'SHA-256' = '{sha256}']", sha256, created, **kwargs)


def domain_indicator(value: str, created: datetime, **kwargs: Any) -> dict[str, Any]:
    """A `domain-name` indicator (ThreatMon also sends IPs, URLs and wallets this way)."""
    kwargs.setdefault("valid_until", created + timedelta(days=90))
    return indicator(f"[domain-name:value = '{value}']", value, created, **kwargs)
