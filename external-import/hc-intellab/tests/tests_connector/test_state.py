import json
from datetime import datetime, timezone

from connector import ConnectorState


def test_a_new_state_is_empty():
    state = ConnectorState()

    assert state.last_run is None
    assert state.last_synced_at is None
    assert state.last_full_sync_at is None


def test_every_field_defaults_to_none():
    assert all(field.default is None for field in ConnectorState.model_fields.values())


def test_the_state_is_json_serializable():
    moment = datetime(2026, 12, 1, tzinfo=timezone.utc)
    state = ConnectorState(
        last_run=moment, last_synced_at=moment, last_full_sync_at=moment
    )

    json.dumps(state.model_dump(mode="json"))
