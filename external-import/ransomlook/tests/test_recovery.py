"""Tests for bounded, resumable recovery of a pinned claims window."""

from datetime import datetime, timezone

import pytest
from connector.recovery import (
    RecoveryCapacityError,
    RecoveryState,
    RecoveryStateError,
)

# pylint: disable=unused-import
from .test_overflow_progress import overflow_source  # noqa: F401

# pylint: enable=unused-import

NAMESPACE = "a" * 64
FIRST = "b" * 64
SECOND = "c" * 64
FINGERPRINT = "d" * 64
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
END = datetime(2026, 1, 2, tzinfo=timezone.utc)


def test_receipts_survive_restart_and_refresh_requires_another_delivery():
    state = RecoveryState.create(NAMESPACE, START, END, 2)
    state.stage({FIRST: FINGERPRINT})
    restored = RecoveryState.load(state.export(), NAMESPACE, 2)
    assert restored.start == START and restored.end == END
    assert restored.matches(FIRST, FINGERPRINT)
    assert not restored.matches(FIRST, "e" * 64)
    restored.begin_refresh()
    assert not restored.matches(FIRST, FINGERPRINT)
    restored.stage({FIRST: FINGERPRINT})
    assert RecoveryState.load(restored.export(), NAMESPACE, 2).matches(
        FIRST, FINGERPRINT
    )


def test_receipt_capacity_failure_is_atomic_and_existing_entry_can_be_updated():
    state = RecoveryState.create(NAMESPACE, START, END, 1)
    state.stage({FIRST: FINGERPRINT})
    previous = state.export()
    with pytest.raises(RecoveryCapacityError):
        state.stage({FIRST: "e" * 64, SECOND: FINGERPRINT})
    assert state.export() == previous
    state.stage({FIRST: "e" * 64})
    assert state.matches(FIRST, "e" * 64)


def test_receipt_preflight_rejects_invalid_and_over_capacity_without_mutating():
    state = RecoveryState.create(NAMESPACE, START, END, 1)
    state.stage({FIRST: FINGERPRINT})
    previous = state.export()
    state.validate_stage({FIRST: "e" * 64})
    with pytest.raises(RecoveryStateError, match="Invalid delivered"):
        state.validate_stage({FIRST: "invalid"})
    with pytest.raises(RecoveryCapacityError):
        state.validate_stage({SECOND: FINGERPRINT})
    assert state.export() == previous


def test_export_is_independent_of_state():
    state = RecoveryState.create(NAMESPACE, START, END, 1)
    state.stage({FIRST: FINGERPRINT})
    exported = state.export()
    exported["receipts"][FIRST]["fingerprint"] = "e" * 64
    assert state.matches(FIRST, FINGERPRINT)


def test_resweep_requirement_survives_restart_and_legacy_refresh_is_reswept():
    state = RecoveryState.create(NAMESPACE, START, END, 1)
    state.begin_refresh()
    state.resweep_required = True
    assert RecoveryState.load(state.export(), NAMESPACE, 1).resweep_required

    legacy = state.export()
    del legacy["resweep_required"]
    assert RecoveryState.load(legacy, NAMESPACE, 1).resweep_required

    legacy["phase"] = "collect"
    assert not RecoveryState.load(legacy, NAMESPACE, 1).resweep_required


def test_retry_priority_survives_restart():
    state = RecoveryState.create(NAMESPACE, START, END, 1)
    state.prioritize_pending = True
    assert RecoveryState.load(state.export(), NAMESPACE, 1).prioritize_pending


@pytest.mark.parametrize(
    "field,value",
    [
        ("namespace", "invalid"),
        ("start", "2026-01-01T00:00:00"),
        ("end", "2025-01-01T00:00:00+00:00"),
        ("phase", "unknown"),
        ("resweep_required", "false"),
        ("prioritize_pending", "true"),
        ("receipts", {FIRST: {"fingerprint": FINGERPRINT, "phase": "refresh"}}),
        ("receipts", {FIRST: {"fingerprint": "bad", "phase": "collect"}}),
    ],
)
def test_invalid_active_state_fails_closed(field, value):
    raw = RecoveryState.create(NAMESPACE, START, END, 1).export()
    raw[field] = value
    with pytest.raises(RecoveryStateError):
        RecoveryState.load(raw, NAMESPACE, 1)


@pytest.mark.parametrize("namespace", [None, "invalid", 42])
def test_invalid_persisted_namespace_is_identified(namespace):
    raw = RecoveryState.create(NAMESPACE, START, END, 1).export()
    raw["namespace"] = namespace
    with pytest.raises(
        RecoveryStateError, match="Invalid persisted recovery namespace"
    ):
        RecoveryState.load(raw, NAMESPACE, 1)


def test_invalid_current_namespace_remains_distinct():
    raw = RecoveryState.create(NAMESPACE, START, END, 1).export()
    with pytest.raises(RecoveryStateError, match="^Invalid recovery namespace$"):
        RecoveryState.load(raw, "invalid", 1)


@pytest.mark.parametrize("field", ["start", "end"])
@pytest.mark.parametrize(
    "value", [None, "invalid", "2026-01-01T00:00:00", "0001-01-01T00:00:00+14:00"]
)
def test_invalid_recovery_timestamp_identifies_field(field, value):
    raw = RecoveryState.create(NAMESPACE, START, END, 1).export()
    raw[field] = value
    with pytest.raises(
        RecoveryStateError,
        match=f"recovery window {field} timestamp.*{type(value).__name__}",
    ):
        RecoveryState.load(raw, NAMESPACE, 1)


def test_oversized_active_state_fails_closed():
    state = RecoveryState.create(NAMESPACE, START, END, 2)
    state.stage({FIRST: FINGERPRINT, SECOND: FINGERPRINT})
    with pytest.raises(RecoveryCapacityError):
        RecoveryState.load(state.export(), NAMESPACE, 1)


def test_absent_state_and_utc_z_timestamp():
    assert RecoveryState.load(None, NAMESPACE, 1) is None
    raw = RecoveryState.create(NAMESPACE, START, END, 1).export()
    raw["start"] = "2026-01-01T00:00:00Z"
    assert RecoveryState.load(raw, NAMESPACE, 1).start == START


def test_namespace_change_retains_window_and_restarts_recovery():
    state = RecoveryState.create(NAMESPACE, START, END, 1)
    state.stage({FIRST: FINGERPRINT})
    state.begin_refresh()
    state.stage({FIRST: FINGERPRINT})
    restored = RecoveryState.load(state.export(), "e" * 64, 1)
    assert restored.start == START and restored.end == END
    assert restored.phase == "collect"
    assert restored.export()["namespace"] == "e" * 64
    assert not restored.matches(FIRST, FINGERPRINT)


def test_namespace_change_refetches_claims_in_pinned_window(
    overflow_source,  # noqa: F811
):
    connector, _, requests, deliveries, state, _, _ = overflow_source
    connector.process_message()
    title = deliveries[0].name.rsplit(" - ", 1)[-1]
    recovery = state["value"]["claims"]["recovery"]
    pinned = recovery["start"], recovery["end"]
    recovery["namespace"] = "e" * 64
    before = sum(
        path.startswith("post/") and params["title"] == title
        for path, params in requests
    )

    connector.process_message()

    after = sum(
        path.startswith("post/") and params["title"] == title
        for path, params in requests
    )
    current = state["value"]["claims"]["recovery"]
    assert (current["start"], current["end"]) == pinned
    assert current["namespace"] == connector._cache_namespace()
    assert after > before


def test_blocked_deferred_window_does_not_pin_recovery(overflow_source):  # noqa: F811
    connector, rows, _, _, state, _, _ = overflow_source
    rows.clear()
    start = datetime(2026, 11, 15, tzinfo=timezone.utc)
    end = datetime(2026, 11, 21, 12, tzinfo=timezone.utc)
    recovery = RecoveryState.create(
        connector._cache_namespace(), start, end, connector.FETCH_CACHE_MAX_ENTRIES
    )
    blocked = {
        "start": "2026-11-01",
        "end": "2026-11-01",
        "reason": "source failure",
        "attempts": connector.config.ransomlook.max_claim_retries,
        "first_failed_at": "2026-11-01T00:00:00+00:00",
        "status": "blocked",
    }
    key = connector._deferred_window_key(blocked["start"], blocked["end"])
    state["value"] = {
        "claims": {"recovery": recovery.export(), "deferred_windows": {key: blocked}}
    }

    connector.process_message()
    assert state["value"]["claims"]["recovery"]["phase"] == "refresh"
    connector.process_message()
    claims = state["value"]["claims"]
    assert "recovery" not in claims
    assert claims["last_successful_run"] == end.isoformat()
    assert claims["deferred_windows"][key]["status"] == "blocked"
