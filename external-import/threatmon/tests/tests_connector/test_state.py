import json
from datetime import datetime, timezone

from connector import ConnectorState


def test_connector_state_fields_default_to_none():
    assert all(field.default is None for field in ConnectorState.model_fields.values())


def test_connector_state_fields_are_set_to_none_on_init():
    state = ConnectorState()
    assert state.last_run is None
    assert state.taxii_collections is None


def test_connector_state_fields_are_json_serializable():
    state = ConnectorState(
        last_run=datetime(2026, 12, 22, tzinfo=timezone.utc),
        taxii_collections={
            "91a7b528-80eb-42ed-a74d-c6fbd5a26116": {
                "added_after": "2026-12-22T09:00:00.000000Z",
                "next": None,
            }
        },
    )
    json.dumps(state.model_dump(mode="json"))


def test_connector_state_round_trip(fake_helper):
    state = ConnectorState()
    state.inject_dependencies(fake_helper)
    state.taxii_collections = {
        "c1": {"added_after": "2026-12-22T09:00:00.000000Z", "next": "abc"}
    }
    state.save()

    loaded = ConnectorState()
    loaded.inject_dependencies(fake_helper)
    loaded.load(force=True)
    assert loaded.taxii_collections == state.taxii_collections
