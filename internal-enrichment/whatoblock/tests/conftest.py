"""Pytest fixtures shared by all the tests.

The tests run offline against answers the IP Intelligence API gave on
17 December 2026, in `tests/fixtures/`. Their addresses, AS numbers and host
names are replaced with documentation values (RFC 5737, RFC 3849, RFC 5398),
the sample hashes with made up digests.
"""

import json
import os
import sys
from datetime import UTC, datetime
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from requests.structures import CaseInsensitiveDict

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings, IPProcessor  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import IPV4Address, IPV6Address  # noqa: E402
from whatoblock_client import WhatoblockClient, api_client  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
# The recorded answers are from 17 December 2026, so the tests run at that time.
NOW = datetime(2026, 12, 17, 10, 30, tzinfo=UTC)


def recorded(name: str) -> dict[str, Any]:
    """A recorded API answer: status, headers and body."""
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


class FakeResponse:
    def __init__(self, record: dict[str, Any]) -> None:
        self.status_code = record["status"]
        self.headers = CaseInsensitiveDict(record["headers"])
        body = record["body"]
        # A string body is sent as it is (not JSON), anything else as JSON.
        self.content = (
            body.encode() if isinstance(body, str) else json.dumps(body).encode()
        )
        self.closed = False

    def iter_content(self, chunk_size: int) -> Any:
        for start in range(0, len(self.content), chunk_size):
            yield self.content[start : start + chunk_size]

    def close(self) -> None:
        self.closed = True


class FakeApi:
    """Answers each request with the next recorded answer, or raises it."""

    def __init__(self, *answers: Any) -> None:
        self.answers = list(answers)
        self.paths: list[str] = []
        self.kwargs: list[dict[str, Any]] = []

    def __call__(self, method: str, path: str, **kwargs: Any) -> FakeResponse:
        self.paths.append(path)
        self.kwargs.append(kwargs)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return FakeResponse(recorded(answer) if isinstance(answer, str) else answer)


def settings_with(whatoblock: dict[str, Any], connector: dict[str, Any] | None = None):
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": connector or {"log_level": "error"},
                    "whatoblock": {"api_key": "test-key", **whatoblock},
                }
            )

    return FakeConnectorSettings()


@pytest.fixture
def connector_settings() -> ConnectorSettings:
    return settings_with({})


@pytest.fixture(autouse=True)
def no_held_keys():
    """A key the API refused in one test is not held in the next."""
    api_client._held_keys.clear()
    yield
    api_client._held_keys.clear()


@pytest.fixture
def sleeps() -> list[float]:
    return []


@pytest.fixture
def make_client(sleeps):
    def make(*answers: Any) -> tuple[WhatoblockClient, FakeApi]:
        client = WhatoblockClient(
            base_url="https://api.whatoblock.com/",
            api_key="test-key",
            sleep=sleeps.append,
        )
        api = FakeApi(*answers)
        client._raw_request = api
        return client, api

    return make


@pytest.fixture
def opencti_api() -> MagicMock:
    """The OpenCTI API the processor uses to update earlier results."""
    api = MagicMock()
    api.indicator.read.return_value = None
    return api


@pytest.fixture
def make_processor(opencti_api, make_client):
    def make(*answers: Any, **whatoblock: Any) -> IPProcessor:
        processor = IPProcessor()
        processor.inject_dependencies(settings=settings_with(whatoblock))
        with patch(
            "connector.enrichment_processors.ip_processor.OpenCTIApiClient",
            return_value=opencti_api,
        ):
            processor.post_init()
        processor.client, _ = make_client(*answers)
        processor.now = lambda: NOW
        return processor

    return make


def message_data(
    ip: str,
    entity_type: str = "IPv4-Addr",
    labels: tuple[str, ...] = (),
    markings: tuple[str, ...] = (),
) -> dict[str, Any]:
    """An enrichment message as pycti hands it to the connector."""
    model = IPV6Address if entity_type == "IPv6-Addr" else IPV4Address
    stix_entity = dict(model(value=ip).to_stix2_object())
    return {
        "event_type": "INTERNAL_ENRICHMENT",
        "entity_id": stix_entity["id"],
        "entity_type": entity_type,
        "enrichment_entity": {
            "id": "internal-id",
            "entity_type": entity_type,
            "observable_value": ip,
            "objectLabel": [{"id": f"label-{v}", "value": v} for v in labels],
            "objectMarking": [
                {
                    "definition_type": "TLP",
                    "definition": m,
                    "standard_id": f"marking-definition--{i:08d}-0000-4000-8000-000000000000",
                }
                for i, m in enumerate(markings)
            ],
        },
        "stix_entity": stix_entity,
        "stix_objects": [dict(stix_entity)],
    }


def build_message(ip: str, **kwargs: Any) -> EnrichmentMessage:
    return EnrichmentMessage.model_validate(
        {**message_data(ip, **kwargs), "from_playbook": False}
    )
