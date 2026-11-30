"""Tests for `ConnectorState`, the connector's persisted checkpoints."""

import json
from datetime import datetime, timezone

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


def test_connector_state_fields_are_json_serializable():
    """OpenCTI persists the state as JSON between two runs."""
    state = ConnectorState(
        last_run=datetime(2024, 1, 1, tzinfo=timezone.utc), ip_etag='"abc"'
    )

    json.dumps(state.model_dump(mode="json"))
