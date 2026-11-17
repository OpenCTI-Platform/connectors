"""Tests for flag evaluation and activation."""

import pytest
from connector_flags.models import Criterion, FlagStatus
from connector_flags.registry import FlagDefinition, FlagRegistry
from connector_flags.runner import apply_flag, evaluate_flag
from support import MANIFEST_RELATIVE_PATH, manifest_text

KEY = "fake_flag"


def _manifest(connector):
    return connector / MANIFEST_RELATIVE_PATH


# ---------------------------------------------------------------------------
# evaluate_flag (read only)
# ---------------------------------------------------------------------------


def test_inactive_flag_with_passing_criteria_is_activatable(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))

    report = evaluate_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ACTIVATABLE
    assert [o.passed for o in report.outcomes] == [True]
    assert report.flag == KEY
    assert report.connector == connector


def test_failing_criterion_blocks_with_reason_and_hint(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    (connector / "BLOCK").write_text("")

    report = evaluate_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.BLOCKED
    (failed,) = report.failed
    assert (failed.id, failed.reason, failed.hint) == (
        "F1",
        "BLOCK file present",
        "remove the BLOCK file",
    )


def test_active_flag_is_reported_active_without_running_criteria(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY, "true"))
    (connector / "BLOCK").write_text("")  # criteria would fail

    report = evaluate_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert report.outcomes == []


def test_a_raising_criterion_is_a_failed_criterion_not_a_crash(
    fake_flag, make_connector
):
    def boom(ctx):
        raise RuntimeError("kaput")

    @FlagRegistry.register
    class Boom(FlagDefinition):
        key = "boom_flag"
        description = "d"
        criteria = (Criterion("B1", "boom", boom),)

    connector = make_connector(manifest_text("boom_flag"))

    report = evaluate_flag(connector, FlagRegistry.get("boom_flag"))

    assert report.status is FlagStatus.BLOCKED
    assert report.failed[0].reason == "Criterion raised RuntimeError: kaput"


def test_connector_with_unknown_type_is_an_error_report(fake_flag, tmp_path):
    odd = tmp_path / "somewhere" / "odd"
    odd.mkdir(parents=True)

    report = evaluate_flag(odd, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ERROR
    assert "Unable to determine connector type" in report.message


def test_missing_manifest_key_is_evaluated_not_skipped(fake_flag, make_connector):
    connector = make_connector('{"slug": "t"}')

    report = evaluate_flag(connector, FlagRegistry.get(KEY))

    # The fake flag has no manifest criterion: the writer will refuse later.
    assert report.status is FlagStatus.ACTIVATABLE


# ---------------------------------------------------------------------------
# apply_flag (the only path that writes)
# ---------------------------------------------------------------------------


def test_apply_activates_and_runs_post_activate(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    before = _manifest(connector).read_bytes()

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ACTIVATED
    assert _manifest(connector).read_bytes() == before.replace(
        b'"fake_flag": false', b'"fake_flag": true'
    )
    assert fake_flag.calls == [connector.resolve()]


def test_apply_without_post_activate_skips_it(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))

    report = apply_flag(connector, FlagRegistry.get(KEY), run_post_activate=False)

    assert report.status is FlagStatus.ACTIVATED
    assert fake_flag.calls == []


def test_apply_on_blocked_connector_writes_nothing(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    (connector / "BLOCK").write_text("")
    before = _manifest(connector).read_bytes()

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.BLOCKED
    assert _manifest(connector).read_bytes() == before
    assert fake_flag.calls == []


def test_active_flag_is_never_modified_even_if_criteria_fail(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY, "true") + "\n")
    (connector / "BLOCK").write_text("")
    path = _manifest(connector)
    before, mtime = path.read_bytes(), path.stat().st_mtime_ns

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert path.read_bytes() == before
    assert path.stat().st_mtime_ns == mtime
    assert fake_flag.calls == []


def test_post_activate_returning_false_rolls_back_exact_bytes(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY) + "\n")
    before = _manifest(connector).read_bytes()
    fake_flag.post_result = False

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ROLLED_BACK
    assert _manifest(connector).read_bytes() == before
    assert fake_flag.calls == [connector.resolve()]
    assert "post-activation" in report.message


def test_post_activate_raising_rolls_back_exact_bytes(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    before = _manifest(connector).read_bytes()
    fake_flag.post_result = RuntimeError("mise exploded")

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ROLLED_BACK
    assert _manifest(connector).read_bytes() == before
    assert "mise exploded" in report.message


def test_interrupt_during_post_activate_still_restores_the_manifest(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY))
    before = _manifest(connector).read_bytes()
    fake_flag.post_result = KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        apply_flag(connector, FlagRegistry.get(KEY))

    assert _manifest(connector).read_bytes() == before


def test_manifest_error_becomes_an_error_report_and_writes_nothing(
    fake_flag, make_connector
):
    connector = make_connector('{"fake_flag": "false"}')
    before = _manifest(connector).read_bytes()

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ERROR
    assert "not a boolean" in report.message
    assert _manifest(connector).read_bytes() == before


def test_rollback_does_not_disable_a_flag_that_was_already_true(
    fake_flag, make_connector
):
    # Second run after a successful one: nothing to roll back, nothing written.
    connector = make_connector(manifest_text(KEY))
    apply_flag(connector, FlagRegistry.get(KEY))
    after_first = _manifest(connector).read_bytes()
    fake_flag.post_result = False

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert _manifest(connector).read_bytes() == after_first
