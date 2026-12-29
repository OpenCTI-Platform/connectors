"""Fixtures shared by the tests. No test uses the network."""

import os
import sys
from datetime import datetime, timezone
from typing import Any

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings, ConnectorState  # noqa: E402
from connector.data_processors import IndicatorsProcessor  # noqa: E402

APK = "a" * 64
OTHER_APK = "b" * 64


class FakeLogger:
    """Keep the messages, so that a test can check them."""

    def __init__(self) -> None:
        self.messages: list[tuple[str, str, dict[str, Any] | None]] = []

    def __getattr__(self, level: str) -> Any:
        return lambda message, meta=None: self.messages.append((level, message, meta))


def make_settings(**options: Any) -> ConnectorSettings:
    """Build valid settings without reading the environment or a file."""

    class FakeSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "connector": {"id": "connector-id", "scope": "Indicator"},
                    "tajapps_android_c2": options,
                }
            )

    return FakeSettings()


@pytest.fixture
def make_processor():
    """Build a processor, as the SDK does, with a fake logger."""

    def _make(
        state: ConnectorState | None = None, **options: Any
    ) -> IndicatorsProcessor:
        processor = IndicatorsProcessor()
        processor.settings = make_settings(**options)
        processor.state = state or ConnectorState()
        processor.logger = FakeLogger()
        processor.post_init()
        return processor

    return _make


def free_row(value: str = "c2.example.com", **changes: Any) -> dict[str, Any]:
    """A row of the free feed."""
    return {
        "value": value,
        "type": "domain",
        "class": "c2",
        "role": "C2",
        "family": "GhostBat RAT",
        "first_seen": "2026-12-01T10:00:00Z",
        "published_at": "2026-12-01T11:00:00Z",
        "public_at": "2026-12-08T11:00:00Z",
        "last_seen": "2026-12-05T10:00:00Z",
        "status": "live",
        "confidence": 95,
        "revived": False,
        "sample_sha256": APK,
        "delivers": [],
        "countries": ["IN"],
        "brands": ["mparivahan"],
        "updated_at": "2026-12-08T11:02:00Z",
        **changes,
    }


def real_time_row(value: str = "c2.example.com", **changes: Any) -> dict[str, Any]:
    """A row of the real-time API."""
    return {
        "public_id": "pid1",
        "value": value,
        "value_type": "domain",
        "family": "GhostBat RAT",
        "malpedia": None,
        "confidence": 95,
        "first_seen": "2026-12-20T10:00:00Z",
        "last_seen": "2026-12-20T10:00:00Z",
        "valid_from": "2026-12-20T10:00:00Z",
        "valid_until": "2099-01-19T10:00:00Z",
        "modified_at": "2026-12-20T11:00:00Z",
        "sample_sha256": APK,
        "tlp": "amber",
        "revoked": False,
        "revived": False,
        "collection": "live",
        "state": "live",
        "indicator_class": "c2",
        "target_countries": ["IN"],
        "links": [],
        **changes,
    }


def date(text: str) -> datetime:
    """Read a UTC date."""
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
