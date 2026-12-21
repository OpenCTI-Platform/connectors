"""Tests for flag evaluation and activation."""

import pytest
from connector_flags.models import Criterion, FlagStatus
from connector_flags.registry import FlagDefinition, FlagRegistry, PostActivateError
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


def test_active_flag_whose_criteria_hold_is_reported_active(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY, "true"))

    report = evaluate_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert [o.passed for o in report.outcomes] == [True]


def test_active_flag_whose_criteria_fail_is_reported_regressed(
    fake_flag, make_connector
):
    connector = make_connector(manifest_text(KEY, "true") + "\n")
    (connector / "BLOCK").write_text("")
    path = _manifest(connector)
    before, mtime = path.read_bytes(), path.stat().st_mtime_ns

    report = evaluate_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.REGRESSED
    assert [o.id for o in report.failed] == ["F1"]
    # Read only: evaluating an active flag never writes.
    assert path.read_bytes() == before
    assert path.stat().st_mtime_ns == mtime
    assert fake_flag.calls == []


def test_a_raising_criterion_is_an_error_not_a_blocked_or_regressed_flag(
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

    assert report.status is FlagStatus.ERROR
    assert report.message == "B1 raised RuntimeError: kaput"


def test_a_raising_criterion_never_writes_the_manifest_on_apply(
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
    path = connector / "__metadata__" / "connector_manifest.json"
    before = path.read_bytes()

    report = apply_flag(connector, FlagRegistry.get("boom_flag"))

    assert report.status is FlagStatus.ERROR
    assert path.read_bytes() == before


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


def test_post_activate_error_message_is_shown_as_is(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY))
    fake_flag.post_result = PostActivateError("mise run gs exited with 1")

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ROLLED_BACK
    assert report.message == (
        "Manifest restored: the post-activation step failed: mise run gs exited with 1"
    )


def test_a_manifest_that_is_not_an_object_does_not_crash_evaluation(
    fake_flag, make_connector
):
    connector = make_connector("[1, 2]")

    report = evaluate_flag(connector, FlagRegistry.get(KEY))

    assert (
        report.status is FlagStatus.ACTIVATABLE
    )  # fake flag has no manifest criterion


# ---------------------------------------------------------------------------
# Advisory (non blocking) criteria
# ---------------------------------------------------------------------------


def test_a_failing_advisory_criterion_does_not_block(advisory_flag, make_connector):
    connector = make_connector(manifest_text("advisory_flag"))
    (connector / "NOTE").write_text("")

    report = evaluate_flag(connector, FlagRegistry.get("advisory_flag"))

    assert report.status is FlagStatus.ACTIVATABLE
    assert report.failed == []
    assert [o.id for o in report.advisories] == ["A2"]
    assert report.advisories[0].blocking is False


def test_a_failing_blocking_criterion_still_blocks_next_to_an_advisory_one(
    advisory_flag, make_connector
):
    connector = make_connector(manifest_text("advisory_flag"))
    (connector / "BLOCK").write_text("")
    (connector / "NOTE").write_text("")

    report = evaluate_flag(connector, FlagRegistry.get("advisory_flag"))

    assert report.status is FlagStatus.BLOCKED
    assert [o.id for o in report.failed] == ["A1"]
    assert [o.id for o in report.advisories] == ["A2"]


def test_apply_activates_despite_a_failing_advisory_criterion(
    advisory_flag, make_connector
):
    connector = make_connector(manifest_text("advisory_flag"))
    (connector / "NOTE").write_text("")

    report = apply_flag(connector, FlagRegistry.get("advisory_flag"))

    assert report.status is FlagStatus.ACTIVATED
    assert b'"advisory_flag": true' in _manifest(connector).read_bytes()
    assert [o.id for o in report.advisories] == ["A2"]


# ---------------------------------------------------------------------------
# Already-active flags: regressions and the schema-generation subset
# ---------------------------------------------------------------------------


def test_active_flag_with_only_an_advisory_failure_is_not_regressed(
    advisory_flag, make_connector
):
    connector = make_connector(manifest_text("advisory_flag", "true"))
    (connector / "NOTE").write_text("")

    report = evaluate_flag(connector, FlagRegistry.get("advisory_flag"))

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert [o.id for o in report.advisories] == ["A2"]


def test_schema_generation_only_keeps_just_the_tagged_criteria(
    schema_flag, make_connector
):
    connector = make_connector(manifest_text("schema_flag", "true"))
    (connector / "X").write_text("")  # a non-schema criterion fails

    full = evaluate_flag(connector, FlagRegistry.get("schema_flag"))
    subset = evaluate_flag(
        connector, FlagRegistry.get("schema_flag"), schema_generation_only=True
    )

    assert full.status is FlagStatus.REGRESSED
    assert subset.status is FlagStatus.ALREADY_ACTIVE
    assert [o.id for o in subset.outcomes] == ["S1"]


def test_schema_generation_only_still_catches_a_schema_failure(
    schema_flag, make_connector
):
    connector = make_connector(manifest_text("schema_flag", "true"))
    (connector / "S").write_text("")

    report = evaluate_flag(
        connector, FlagRegistry.get("schema_flag"), schema_generation_only=True
    )

    assert report.status is FlagStatus.REGRESSED
    assert [o.id for o in report.failed] == ["S1"]


def test_schema_generation_only_never_shortens_the_check_of_an_inactive_flag(
    schema_flag, make_connector
):
    # "activatable" must mean every required criterion holds.
    connector = make_connector(manifest_text("schema_flag", "false"))
    (connector / "X").write_text("")

    report = evaluate_flag(
        connector, FlagRegistry.get("schema_flag"), schema_generation_only=True
    )

    assert report.status is FlagStatus.BLOCKED
    assert [o.id for o in report.outcomes] == ["S1", "X1"]


def test_apply_leaves_a_regressed_flag_alone(fake_flag, make_connector):
    connector = make_connector(manifest_text(KEY, "true"))
    (connector / "BLOCK").write_text("")
    path = _manifest(connector)
    before = path.read_bytes()

    report = apply_flag(connector, FlagRegistry.get(KEY))

    assert report.status is FlagStatus.ALREADY_ACTIVE
    assert path.read_bytes() == before
    assert fake_flag.calls == []
