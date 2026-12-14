import json
from datetime import datetime, timezone

from connector import ConnectorState


def test_all_fields_default_to_none():
    assert all(field.default is None for field in ConnectorState.model_fields.values())
    state = ConnectorState()
    assert state.intrusion_sets_last_modified is None
    assert state.malware_last_modified is None
    assert state.tools_last_modified is None
    assert state.campaigns_last_modified is None


def test_datetime_round_trip():
    when = datetime(2026, 5, 5, 12, 47, 8, tzinfo=timezone.utc)
    state = ConnectorState(malware_last_modified=when)

    stored = json.loads(json.dumps(state.to_json()))
    restored = ConnectorState(**stored)

    assert restored.malware_last_modified == when


def test_legacy_extra_keys_are_kept():
    state = ConnectorState(
        **{"cursor_intrusion-sets": "2026-01-01", "fingerprints": {}}
    )

    assert state.to_json()["cursor_intrusion-sets"] == "2026-01-01"
