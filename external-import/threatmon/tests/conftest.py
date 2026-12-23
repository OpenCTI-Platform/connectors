"""Shared fixtures. Every test runs against local mocks, never against ThreatMon."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import pytest

TESTS_DIR = os.path.dirname(__file__)
sys.path.append(os.path.join(TESTS_DIR, "..", "src"))
sys.path.append(TESTS_DIR)

from connector import ConnectorSettings, ConnectorState  # noqa: E402
from mock.mock_external import MockExternalApi  # noqa: E402
from mock.mock_taxii import MockTaxiiServer  # noqa: E402

TEST_IOC_KEY = "test-ioc-key"
TEST_EXTERNAL_KEY = "test-external-key"


def settings_dict(**threatmon: Any) -> dict[str, Any]:
    """A valid settings dict, with ThreatMon options overridden."""
    return {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "connector": {
            "id": "b71753ab-53dd-4033-9920-519bfb5c5a68",
            "name": "ThreatMon",
            "scope": "Indicator",
            "log_level": "error",
            "duration_period": "PT1H",
        },
        "threatmon": {"ioc_api_key": TEST_IOC_KEY, **threatmon},
    }


def make_settings(**threatmon: Any) -> ConnectorSettings:
    """`ConnectorSettings` built from `settings_dict` (no env, no config.yml)."""
    data = settings_dict(**threatmon)

    class TestConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(data)

    return TestConnectorSettings()


class FakeWorkApi:
    """The `helper.api.work` calls made by the SDK work manager."""

    def __init__(self) -> None:
        self.works: dict[str, dict[str, Any]] = {}

    def initiate_work(self, connect_id: str, name: str) -> str:
        work_id = f"work-{len(self.works) + 1}"
        self.works[work_id] = {"name": name, "status": "running", "message": None}
        return work_id

    def to_processed(self, work_id: str, message: str, in_error: bool = False) -> None:
        self.works[work_id].update(
            status="error" if in_error else "done", message=message
        )

    def delete(self, id: str) -> None:  # noqa: A002 (pycti signature)
        self.works[id]["status"] = "deleted"


class FakeApi:
    def __init__(self) -> None:
        self.work = FakeWorkApi()


class ContainerKilled(BaseException):
    """The process dies (OOM, `docker kill`): no `except`/`finally` code saves anything."""


class FakeHelper:
    """A stand-in for `OpenCTIConnectorHelper`: records bundles and the state."""

    connect_id = "b71753ab-53dd-4033-9920-519bfb5c5a68"

    def __init__(self) -> None:
        self.api = FakeApi()
        self.bundles: list[list[dict[str, Any]]] = []
        self.stored_state: dict[str, Any] | None = None
        self.state_saves = 0
        self.fail_send_on: set[int] = set()  # bundle numbers (1-based) that fail
        self.kill_on: set[int] = set()  # bundle numbers where the process dies

    def stix2_create_bundle(self, items: list[Any]) -> str:
        objects = [
            json.loads(item.serialize()) if hasattr(item, "serialize") else item
            for item in items
        ]
        return json.dumps({"type": "bundle", "objects": objects})

    def send_stix2_bundle(
        self, bundle: str, work_id: str | None = None, **kwargs: Any
    ) -> list[str]:
        number = len(self.bundles) + 1
        if number in self.kill_on:
            self.kill_on.discard(number)
            raise ContainerKilled
        if number in self.fail_send_on:
            self.fail_send_on.discard(number)
            raise ConnectionError("RabbitMQ is not reachable")
        self.bundles.append(json.loads(bundle)["objects"])
        return [bundle]

    def get_state(self) -> dict[str, Any] | None:
        return json.loads(json.dumps(self.stored_state)) if self.stored_state else None

    def set_state(self, state: dict[str, Any]) -> None:
        self.stored_state = json.loads(json.dumps(state))
        self.state_saves += 1

    def force_ping(self) -> None:
        pass

    # Helpers for assertions
    def sent_objects(self, stix_type: str | None = None) -> list[dict[str, Any]]:
        return [
            obj
            for bundle in self.bundles
            for obj in bundle
            if stix_type is None or obj["type"] == stix_type
        ]


@pytest.fixture
def mock_taxii():
    """A running mock ThreatMon TAXII server."""
    server = MockTaxiiServer(api_key=TEST_IOC_KEY).start()
    yield server
    server.stop()


@pytest.fixture
def fake_helper() -> FakeHelper:
    return FakeHelper()


@pytest.fixture
def connector_state(fake_helper: FakeHelper) -> ConnectorState:
    state = ConnectorState()
    state.inject_dependencies(fake_helper)
    return state


@pytest.fixture
def mock_external():
    """A running mock ThreatMon External API."""
    server = MockExternalApi(api_key=TEST_EXTERNAL_KEY).start()
    yield server
    server.stop()


def run_once(connector) -> list[Exception]:
    """Run the connector once, like the scheduler; return the reported errors."""

    def flatten(exc: BaseException) -> list[BaseException]:
        if isinstance(exc, BaseExceptionGroup):  # flattened like pycti does
            return [leaf for inner in exc.exceptions for leaf in flatten(inner)]
        return [exc]

    try:
        connector.callback()
    except ExceptionGroup as group:
        return flatten(group)
    return []
