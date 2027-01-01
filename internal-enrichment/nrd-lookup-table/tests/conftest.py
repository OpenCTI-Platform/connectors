"""Fixtures shared by the tests."""

import hashlib
import json
import os
import sys
from typing import Any

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

import nrd_table  # noqa: E402
from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import DomainName, Hostname  # noqa: E402

LAYER = {"seg": 8, "nseg": 1, "cells": 24}


def make_table(domain: str) -> bytes:
    """A small table file that lists one domain, to exercise the reader."""
    mask = nrd_table._MASK
    digest = nrd_table._siphash(domain.encode())
    body = bytearray(LAYER["cells"] + (LAYER["cells"] + 7) // 8)
    body[nrd_table._cells(LAYER, digest)[0]] = (
        (digest ^ digest >> 29) * 0xBF58476D1CE4E5B9 & mask
    ) >> 56
    second = (digest ^ digest >> 31) * 0x94D049BB133111EB & mask
    cell = nrd_table._cells(LAYER, second)[0]
    body[LAYER["cells"] + cell // 8] |= 1 << (cell % 8)
    header = {"layer1": LAYER, "layer2": LAYER}
    return json.dumps(header).encode() + b"\n" + bytes(body)


class FakeServer:
    """Serve the manifests and the table files from memory."""

    def __init__(self, tables: dict[int, bytes]) -> None:
        self.tables = tables
        self.requests: list[str] = []
        self.fail = False

    def __call__(self, url: str) -> bytes:
        self.requests.append(url)
        if self.fail:
            raise OSError("unreachable")
        name = url.rsplit("/", 1)[1]
        raw = self.tables[int(name.split("-")[1].split("d")[0])]
        if name.endswith(".json"):
            return json.dumps({"sha256": hashlib.sha256(raw).hexdigest()}).encode()
        return raw


class StubConnectorSettings(ConnectorSettings):
    """Valid settings that read neither the environment nor `config.yml`."""

    @classmethod
    def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
        return handler(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {"id": "connector-id", "log_level": "error"},
            }
        )


@pytest.fixture
def connector_settings() -> StubConnectorSettings:
    return StubConnectorSettings()


def make_message(entity, entity_type: str) -> EnrichmentMessage:
    stix_entity = entity.to_stix2_object()
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-internal-id",
                "entity_type": entity_type,
                "objectMarking": [],
            },
            "stix_entity": dict(stix_entity),
            "stix_objects": [dict(stix_entity)],
            "from_playbook": False,
        }
    )


@pytest.fixture
def domain_message() -> EnrichmentMessage:
    return make_message(DomainName(value="fresh-shop.com"), "Domain-Name")


@pytest.fixture
def hostname_message() -> EnrichmentMessage:
    return make_message(Hostname(value="login.fresh-shop.com"), "Hostname")
