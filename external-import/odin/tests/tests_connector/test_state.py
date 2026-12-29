import json
from datetime import datetime, timezone

from connector import ConnectorState


def test_connector_state_fields_default_to_none():
    assert all(field.default is None for field in ConnectorState.model_fields.values())


def test_connector_state_fields_are_set_to_none_on_init():
    state = ConnectorState()

    assert state.last_run is None
    assert state.threat_feed_last_updated is None


def test_connector_state_fields_are_json_serializable():
    state = ConnectorState(
        last_run=datetime(2024, 1, 1, tzinfo=timezone.utc),
        threat_feed_last_updated=datetime(2024, 1, 2, tzinfo=timezone.utc),
    )

    state_json = state.model_dump(mode="json")

    json.dumps(state_json)
