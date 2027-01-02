import json
from datetime import datetime, timezone

from connector import ConnectorState


def test_checkpoints_default_to_none():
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


def test_legacy_cursor_is_read_then_dropped():
    state = ConnectorState(
        **{
            "cursor_malware": "2026-01-01T10:00:00.000Z",
            "cursor_tools": "2026-02-01T00:00:00Z",
            "managed_ids": {"malware": ["x"]},
        }
    )

    assert state.legacy_cursor("malware") == datetime(
        2026, 1, 1, 10, tzinfo=timezone.utc
    )
    state.drop_legacy("malware")
    stored = state.to_json()
    assert "cursor_malware" not in stored
    assert "managed_ids" not in stored
    assert "cursor_tools" in stored


def test_invalid_legacy_cursor_is_ignored():
    assert ConnectorState(cursor_malware="nope").legacy_cursor("malware") is None
    assert ConnectorState().legacy_cursor("malware") is None
