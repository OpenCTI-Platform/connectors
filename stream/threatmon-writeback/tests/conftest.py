"""Shared fixtures. Every test runs against local mocks, never against ThreatMon."""

from __future__ import annotations

import json
import os
import sys
from types import SimpleNamespace
from typing import Any

import pytest

TESTS_DIR = os.path.dirname(__file__)
sys.path.append(os.path.join(TESTS_DIR, "..", "src"))
sys.path.append(TESTS_DIR)

from connector import ConnectorSettings, ThreatMonWritebackConnector  # noqa: E402
from connector.mapping import alarm_stix_id  # noqa: E402
from mock.mock_status import MockStatusApi  # noqa: E402

TEST_KEY = "test-external-key"
IMPORT_USER_ID = "88ec0c6a-13ce-5e39-b486-354fe4a7084f"
ANALYST_USER_ID = "4bedb1ed-34f6-4c1b-87e9-b64e7c8e2207"
OCTI_EXT = "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba"
ALARM_CODE = 23359573


def settings_dict(**threatmon: Any) -> dict[str, Any]:
    """A valid settings dict, with ThreatMon options overridden."""
    return {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "connector": {"live_stream_id": "live"},
        "threatmon_writeback": {
            "api_key": TEST_KEY,
            "import_user_ids": IMPORT_USER_ID,
            **threatmon,
        },
    }


def make_settings(**threatmon: Any) -> ConnectorSettings:
    data = settings_dict(**threatmon)

    class StubSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(data)

    return StubSettings()


class RecordingLogger:
    """Collects the connector logs."""

    def __init__(self) -> None:
        self.records: list[tuple[str, str, dict[str, Any]]] = []

    def _log(self, level: str, message: str, meta: Any = None) -> None:
        self.records.append((level, message, dict(meta or {})))

    def debug(self, message: str, meta: Any = None) -> None:
        self._log("debug", message, meta)

    def info(self, message: str, meta: Any = None) -> None:
        self._log("info", message, meta)

    def warning(self, message: str, meta: Any = None) -> None:
        self._log("warning", message, meta)

    def error(self, message: str, meta: Any = None) -> None:
        self._log("error", message, meta)

    def levels(self, level: str) -> list[str]:
        return [m for lvl, m, _ in self.records if lvl == level]


class FakeClock:
    """A monotonic clock the tests move forward."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class ConnectorInfo:
    """Records the errors reported to OpenCTI (helper.connector_info)."""

    def __init__(self) -> None:
        self.errors: list[dict[str, Any]] = []

    def add_error(self, code: str, message: str, criticity: int) -> None:
        self.errors.append({"code": code, "message": message, "criticity": criticity})


def make_connector(
    mock: MockStatusApi, **threatmon: Any
) -> ThreatMonWritebackConnector:
    """A connector writing to the mock, without waits, on a fake clock.

    The queue worker is not started: a submitted change is sent at once, and
    `retry(connector, seconds)` sends the retries due after `seconds`.
    """
    settings = make_settings(api_url=mock.url, **threatmon)
    helper = SimpleNamespace(
        connector_logger=RecordingLogger(),
        connector_info=ConnectorInfo(),
        connect_live_stream_id="live",
        connect_live_stream_start_timestamp=None,
        get_state=lambda: None,
    )
    connector = ThreatMonWritebackConnector(config=settings, helper=helper)
    connector.client._sleep = lambda _s: None
    connector.client._throttle._sleep = lambda _s: None
    connector.clock = FakeClock()
    connector.queue._clock = connector.clock
    return connector


def retry(connector: ThreatMonWritebackConnector, seconds: float) -> None:
    """Move the fake clock forward and send what is due."""
    connector.clock.now += seconds
    connector.queue.run_due()


def incident(
    code: Any = ALARM_CODE, stix_ids: Any = None, **overrides: Any
) -> dict[str, Any]:
    """An Incident as the live stream sends it (OpenCTI 7, captured in the lab).

    ``stix_ids`` defaults to the ID the import derives from the alarm code
    (OpenCTI keeps the sent ID there, next to its own ``id``).
    """
    entity = {
        "id": "incident--0f3c3b9e-6b2f-5a51-9b7f-1c2d3e4f5a6b",
        "type": "incident",
        "spec_version": "2.1",
        "name": f"[ThreatMon #{code}] Phishing Domain Detected",
        "created_by_ref": "identity--78917f36-470d-5b54-9bff-786691363d19",
        "external_references": [
            {
                "source_name": "ThreatMon",
                "external_id": str(code),
                "url": f"https://dashboard.threatmonit.io/alerts/dashboard?alertCode={code}",
            }
        ],
        "extensions": {
            OCTI_EXT: {
                "extension_type": "property-extension",
                "id": "52b9e0bc-04fb-4c8a-b20d-111cddffbebe",
                "type": "Incident",
                "creator_ids": [IMPORT_USER_ID],
                "created_by_ref_id": "743cd70e-685f-4280-a0ff-24ac207341db",
                "workflow_id": "1c6ef372-f160-49b1-b659-7ac60c7a9aec",
                "workflow_status_name": "CLOSED",
            }
        },
    }
    entity.update(overrides)
    octi = (entity.get("extensions") or {}).get(OCTI_EXT)
    if isinstance(octi, dict):
        if stix_ids is None:
            kind = str(entity.get("type"))
            stix_ids = [alarm_stix_id(kind, int(code))] if str(code).isdigit() else []
        octi["stix_ids"] = stix_ids
    return entity


def status_patch(name: str = "CLOSED", op: str = "replace") -> list[dict[str, Any]]:
    """The context.patch of a workflow change (captured in the lab)."""
    return [
        {"op": "replace", "path": "/modified", "value": "2026-12-22T19:01:02.345Z"},
        {"op": op, "path": f"/extensions/{OCTI_EXT}/workflow_id", "value": "x"},
        {
            "op": op,
            "path": f"/extensions/{OCTI_EXT}/workflow_status_name",
            "value": name,
        },
        {
            "op": op,
            "path": f"/extensions/{OCTI_EXT}/workflow_status_scope",
            "value": "GLOBAL",
        },
    ]


def message(
    entity: dict[str, Any] | None = None,
    patch: Any = None,
    user_id: str = ANALYST_USER_ID,
    event: str = "update",
) -> SimpleNamespace:
    payload = {
        "data": entity if entity is not None else incident(),
        "origin": {"user_id": user_id, "referer": "http://localhost:8088/"},
        "context": {"patch": patch if patch is not None else status_patch()},
        "message": "updates `Workflow status`",
        "version": "4",
    }
    return SimpleNamespace(event=event, id="1-0", data=json.dumps(payload))


@pytest.fixture
def mock_status():
    server = MockStatusApi(TEST_KEY).start()
    server.alarms[ALARM_CODE] = "Open"
    yield server
    server.stop()
