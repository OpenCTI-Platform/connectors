"""Shared pytest fixtures + helpers for the whisper-opencti test suite.

pytest auto-discovers ``conftest.py`` and makes its fixtures available to
every test module in the same directory tree without per-file imports.
Layout matches the upstream OpenCTI-Platform/connectors template — see
the [`tests/conftest.py`](https://github.com/OpenCTI-Platform/connectors/blob/master/templates/internal-enrichment/tests/conftest.py)
in the canonical internal-enrichment skeleton.

Fixtures:

- ``helper`` — a v7 ``OpenCTIConnectorHelper`` mock with an identity-ish
  ``stix2_create_bundle`` side_effect, so tests can ``json.loads`` the
  serialized bundle out of ``send_stix2_bundle.call_args``.
- ``graph`` - a ``FakeGraph`` that answers each graph lookup separately.
- ``client`` - the ``WhisperClient`` mock behind ``graph``.
- ``make_config`` - factory returning real ``ConnectorSettings`` (connectors-sdk
  ``BaseConnectorSettings``) instances with sane test defaults. Override
  ``whisper:`` fields via keyword arguments. The SDK loads config from env /
  ``config.yml`` and ignores constructor kwargs, so the factory injects test
  values through a stub subclass that overrides ``_load_config_dict`` — the
  same pattern the upstream domaintools tests use.
- ``config`` — convenience: a ``ConnectorSettings`` built via ``make_config()``
  with no overrides.
- ``connector`` — a ``WhisperConnector`` wired up with the above three.

Module-level helpers (not fixtures):

- ``_v7_payload(observable, *, event_type, stix_objects)`` — builds the v7
  internal-enrichment callback dict. Tests use this rather than crafting
  the dict by hand so the shape stays consistent across the suite.
"""

import json
import os
import sys
from typing import ClassVar
from unittest.mock import MagicMock

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector.connector import WhisperConnector  # noqa: E402
from connector.settings import ConnectorSettings  # noqa: E402
from connector.whisper_client import CypherResult, Quota, WhisperClient  # noqa: E402


def _test_config(connector_overrides: dict | None = None, **whisper_overrides) -> dict:
    """Build the fixed in-memory config dict the settings stubs load from.

    ``connector_overrides`` are merged into the ``connector:`` block so a
    caller can do ``_test_config(connector_overrides={"max_tlp": "TLP:AMBER"})``,
    and ``whisper_overrides`` into the ``whisper:`` block.
    """
    return {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "connector": {
            "id": "11111111-1111-1111-1111-111111111111",
            "name": "Whisper",
            "scope": "IPv4-Addr,IPv6-Addr,Domain-Name,Autonomous-System",
            "log_level": "error",
            "auto": False,
            "max_tlp": "TLP:RED",
            **(connector_overrides or {}),
        },
        "whisper": {
            "api_url": "https://api.whisper.test",
            "api_key": "test-key",
            **whisper_overrides,
        },
    }


class StubConnectorSettings(ConnectorSettings):
    """``ConnectorSettings`` that loads from an in-memory config dict.

    The connectors-sdk ``BaseConnectorSettings`` loads config from env vars and
    ``config.yml`` and ignores constructor kwargs, so tests can't just pass
    values in. Instead we subclass and override ``_load_config_dict`` (the
    SDK's wrap-validator that does the load) to return the ``_config`` class
    attribute — the upstream domaintools tests use exactly this stub pattern.

    Module-level (rather than a closure inside ``build_settings``) so
    ``tests/test_settings.py`` can import it directly: the upstream Verified
    linter (VC325) requires a valid-input ``*Settings()`` instantiation in
    that file, and it does not scan ``conftest.py``.
    """

    # ClassVar keeps pydantic from treating this as a private instance attr,
    # so `cls._config` stays readable from the classmethod below.
    _config: ClassVar[dict] = _test_config()

    @classmethod
    def _load_config_dict(cls, data, handler):
        return handler(cls._config)


def build_settings(
    connector_overrides: dict | None = None, **whisper_overrides
) -> ConnectorSettings:
    """Construct a ``ConnectorSettings`` from a fixed in-memory config dict.

    ``connector_overrides`` are merged into the ``connector:`` block and
    ``whisper_overrides`` into the ``whisper:`` block, so a test can do
    ``build_settings(connector_overrides={"max_tlp": "TLP:AMBER"})``. A
    throwaway subclass carries the override-merged dict so
    ``StubConnectorSettings`` itself stays immutable (its own ``_config`` is
    the no-overrides default).
    """

    class _StubSettings(StubConnectorSettings):
        _config: ClassVar[dict] = _test_config(connector_overrides, **whisper_overrides)

    return _StubSettings()


@pytest.fixture
def helper():
    """v7 helper: ``stix2_create_bundle`` is the only helper API we use
    on the send path; we mock it as identity-ish so test bodies can read
    the serialized bundle from ``send_stix2_bundle.call_args``.
    """
    h = MagicMock()

    # Identity-ish: pass through a serialized JSON form of the objects
    # list so tests can json.loads the call_args and inspect the bundle.
    # Handle both stix2 objects (which have .serialize()) and raw dicts
    # (e.g. the playbook-passthrough path forwards the worker-supplied
    # stix_objects list verbatim).
    def _create_bundle(objects):
        return json.dumps(
            {
                "objects": [
                    json.loads(o.serialize()) if hasattr(o, "serialize") else o
                    for o in objects
                ]
            }
        )

    h.stix2_create_bundle.side_effect = _create_bundle
    return h


# Text that identifies each lookup's query. Checked in order.
_LOOKUP_MARKERS: tuple[tuple[str, str], ...] = (
    ("seed", "CALL whisper.context("),
    ("identify", "CALL whisper.identify("),
    ("assess", "CALL whisper.assess("),
    ("explain", "CALL whisper.explain("),
    ("history", "CALL whisper.history."),
    ("variants", "CALL whisper.variants("),
    ("count", "count(m)"),
    ("outbound", "HAS_REGISTRAR"),
    ("contacts", "HAS_EMAIL"),
    ("inbound", "NAMESERVER_FOR|MAIL_FOR|CHILD_OF"),
    ("links_out", "-[r:LINKS_TO]->"),
    ("links_in", "<-[r:LINKS_TO]-"),
    ("ptr", "HAS_PTR"),
    ("location", "LOCATED_IN"),
    ("network", "ROUTES"),
    ("static", "BELONGS_TO"),
    ("asn_neighbours", "BGP_NEIGHBOR"),
    ("asn_seed", "MATCH (n:ASN"),
)


class FakeGraph:
    """A ``WhisperClient`` stand-in that answers per lookup.

    ``graph["outbound"] = [...]`` sets the rows of one lookup, an exception
    instance makes it raise, and an unset lookup returns no rows. ``asked``
    lists the lookups that ran, in order.
    """

    def __init__(self) -> None:
        self.answers: dict[str, list | Exception] = {}
        self.asked: list[str] = []
        self.queries: dict[str, str] = {}
        self.quota: Quota | Exception = Quota()
        self.client = MagicMock(spec=WhisperClient)
        self.client.execute_cypher.side_effect = self._execute
        self.client.get_quota.side_effect = self._get_quota

    def __setitem__(self, lookup: str, answer: list | Exception) -> None:
        assert lookup in dict(_LOOKUP_MARKERS), lookup
        self.answers[lookup] = answer

    def _get_quota(self) -> Quota:
        if isinstance(self.quota, Exception):
            raise self.quota
        return self.quota

    def _execute(self, query: str) -> CypherResult:
        lookup = next(name for name, marker in _LOOKUP_MARKERS if marker in query)
        self.asked.append(lookup)
        self.queries[lookup] = query
        answer = self.answers.get(lookup, [])
        if isinstance(answer, Exception):
            raise answer
        return CypherResult(columns=[], rows=answer, statistics={"executionTimeMs": 1})


@pytest.fixture
def graph():
    return FakeGraph()


@pytest.fixture
def client(graph):
    return graph.client


@pytest.fixture
def make_config():
    """Factory for ``ConnectorSettings`` instances. Default
    ``connector.max_tlp=TLP:RED`` keeps every test observable below the
    ceiling unless a test overrides it via
    ``make_config(connector_overrides={"max_tlp": "TLP:AMBER"})``.
    Override ``whisper:`` fields via keyword arguments.
    """

    def _factory(
        connector_overrides: dict | None = None, **overrides
    ) -> ConnectorSettings:
        return build_settings(connector_overrides, **overrides)

    return _factory


@pytest.fixture
def config(make_config):
    return make_config()


@pytest.fixture
def connector(helper, config, client):
    return WhisperConnector(helper=helper, config=config, client=client)


def neighbour(rel: str, label: str, name: str, **properties) -> dict:
    """One row of a neighbour lookup."""
    return {"rel": rel, "label": label, "name": name, **properties}


def _v7_payload(
    observable: dict,
    *,
    event_type: str = "create",
    stix_objects: list | None = None,
) -> dict:
    """Build a v7 ``_process_message`` data dict.

    The v7 internal-enrichment callback receives the observable directly
    (no ``helper.api.stix_cyber_observable.read`` round-trip), plus a
    STIX-form view and the bundle's ``stix_objects`` for playbook
    pass-through. Default ``event_type="create"`` simulates a real-time
    enrichment request; pass ``event_type=None`` to simulate a playbook
    chain.
    """
    payload = {
        "enrichment_entity": observable,
        "stix_entity": observable,
        "stix_objects": stix_objects or [],
    }
    if event_type is not None:
        payload["event_type"] = event_type
    return payload
