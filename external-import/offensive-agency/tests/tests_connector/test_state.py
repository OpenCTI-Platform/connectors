"""Tests for `ConnectorState` -- the connector's persisted checkpoints.

These tests only check the generic contract every state class must respect,
regardless of which checkpoint fields it defines: it must be safe to build
with no data (a brand new connector has never run before), and every field
must be JSON-serializable, since that is how OpenCTI persists it between two
runs. Parsing it back is pydantic/`connectors-sdk`'s own responsibility, and
is not re-tested here.

"""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from connector import ConnectorState


def test_connector_state_fields_default_to_none():
    """
    Every field in `ConnectorState` must default to `None`, so they're all
    optional *and* removable from the state.
    """
    assert all(field.default is None for field in ConnectorState.model_fields.values())


def test_connector_state_fields_are_set_to_none_on_init():
    """
    A connector that never ran before must start from a clean state: every
    field must be set to `None` (no `field_validator`/`model_validator` should override defaults).
    """
    state = ConnectorState()

    assert state.last_run is None
    assert state.hosts_ref_day is None
    assert state.domains_ref_day is None


def test_connector_state_fields_are_json_serializable():
    """
    OpenCTI persists the connector state as JSON between two runs. Every
    field must therefore serialize to a JSON-safe value (e.g. a `datetime`
    becomes an ISO 8601 string).
    """
    state = ConnectorState(
        last_run=datetime(2024, 1, 1, tzinfo=timezone.utc),
        hosts_ref_day="2026-12-06",
        domains_ref_day="2026-12-05",
    )

    state_json = state.model_dump(mode="json")

    json.dumps(state_json)  # must not raise: every value is JSON-safe


def _loaded_state(stored: dict) -> ConnectorState:
    """A state that already holds checkpoints, then loads `stored` from OpenCTI."""
    state = ConnectorState(hosts_ref_day="2026-12-06", domains_ref_day="2026-12-05")
    helper = MagicMock()
    helper.get_state.return_value = stored
    state.inject_dependencies(helper)
    state.load()
    return state


def test_load_should_forget_checkpoints_cleared_from_the_ui():
    """
    Resetting the state from the OpenCTI UI stores an empty state: the next
    load must drop the checkpoints, so that the next run imports again from
    the start date.
    """
    state = _loaded_state({})

    assert state.hosts_ref_day is None
    assert state.domains_ref_day is None


def test_load_should_keep_the_stored_checkpoints():
    state = _loaded_state({"hosts_ref_day": "2026-12-07"})

    assert state.hosts_ref_day == "2026-12-07"
    assert state.domains_ref_day is None


def test_load_should_not_reset_checkpoints_when_loading_is_refused():
    """
    The SDK refuses to load over unsaved changes: the checkpoints of the run
    in progress must then stay untouched.
    """
    state = _loaded_state({"hosts_ref_day": "2026-12-07"})
    state.hosts_ref_day = "2026-12-08"

    with pytest.warns(UserWarning):
        state.load()

    assert state.hosts_ref_day == "2026-12-08"
