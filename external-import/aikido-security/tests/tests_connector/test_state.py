"""Tests for `ConnectorState`, the connector's persisted checkpoints."""

import json
from datetime import datetime, timezone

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
    assert state.malware_last_updated is None


def test_connector_state_fields_are_json_serializable():
    """
    OpenCTI persists the connector state as JSON between two runs. Every
    field must therefore serialize to a JSON-safe value (e.g. a `datetime`
    becomes an ISO 8601 string).
    """
    state = ConnectorState(
        last_run=datetime(2024, 1, 1, tzinfo=timezone.utc),
        malware_last_updated=datetime(2024, 1, 2, tzinfo=timezone.utc),
    )

    state_json = state.model_dump(mode="json")

    json.dumps(state_json)  # must not raise: every value is JSON-safe
