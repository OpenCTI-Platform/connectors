"""Tests for `ConnectorState`, the connector's persisted checkpoints."""

import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

from connector import ConnectorState
from connector.settings import RiskList


def test_connector_state_fields_default_to_none():
    """Every field defaults to `None`, so a first run starts from a clean state."""
    assert all(field.default is None for field in ConnectorState.model_fields.values())


def test_connector_state_has_one_etag_per_risk_list():
    """The processor reads and writes `<risk list>_etag`."""
    assert {f"{risk_list}_etag" for risk_list in RiskList} <= set(
        ConnectorState.model_fields
    )


def test_connector_state_has_one_settings_fingerprint_per_risk_list():
    """The processor stores the fingerprint of the settings next to the ETag."""
    assert {f"{risk_list}_settings" for risk_list in RiskList} <= set(
        ConnectorState.model_fields
    )


def test_connector_state_fields_are_json_serializable():
    """OpenCTI persists the state as JSON between two runs."""
    state = ConnectorState(last_run=datetime(2024, 1, 1, tzinfo=UTC), ip_etag='"abc"')

    json.dumps(state.model_dump(mode="json"))


def test_forced_load_drops_checkpoints_not_stored_on_opencti():
    """A checkpoint set by a failed run must not survive into the next run."""
    state = ConnectorState()
    state.inject_dependencies(MagicMock(get_state=lambda: {"domain_etag": '"d"'}))
    state.ip_etag = '"set by a failed run"'

    state.load(force=True)

    assert state.ip_etag is None
    assert state.domain_etag == '"d"'
