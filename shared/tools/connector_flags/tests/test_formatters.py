"""Tests for the output formatters."""

import json
from pathlib import Path

from connector_flags.formatters import (
    format_github,
    format_json,
    format_markdown,
    format_text,
)
from connector_flags.models import CriterionOutcome, FlagReport, FlagStatus


def _report(
    status: FlagStatus,
    connector: str = "external-import/foo",
    outcomes: list[CriterionOutcome] | None = None,
    message: str = "",
) -> FlagReport:
    return FlagReport(
        connector=Path(connector),
        flag="manager_supported",
        status=status,
        outcomes=outcomes or [],
        message=message,
    )


PASS = CriterionOutcome("C1", "manifest", True, "", None)
NOTE = CriterionOutcome("C9", "tests", False, "no tests", "add tests", blocking=False)
FAIL = CriterionOutcome("C5", "dependencies", False, "pydantic missing", "add it")

READY = _report(FlagStatus.ACTIVATABLE, outcomes=[PASS])
READY_WITH_NOTE = _report(
    FlagStatus.ACTIVATABLE, "external-import/noted", outcomes=[PASS, NOTE]
)
BLOCKED = _report(FlagStatus.BLOCKED, "external-import/bar", outcomes=[PASS, FAIL])
ACTIVE = _report(FlagStatus.ALREADY_ACTIVE, "external-import/baz")
REGRESSED = _report(
    FlagStatus.REGRESSED,
    "external-import/broken",
    outcomes=[PASS, FAIL],
)
ERROR = _report(FlagStatus.ERROR, "somewhere/odd", message="bad\nthing")


# --- github ----------------------------------------------------------------


def test_github_emits_a_notice_on_the_manifest_for_activatable_only():
    out = format_github([READY, BLOCKED, ACTIVE])

    assert out.splitlines() == [
        "::notice file=external-import/foo/__metadata__/connector_manifest.json,"
        "title=manager_supported can be enabled::"
        "external-import/foo meets the required manager_supported criteria. "
        "Enable it with: connector-flags apply external-import/foo"
    ]


def test_github_reports_a_tool_error_as_a_warning_with_escaping():
    (line,) = format_github([ERROR]).splitlines()

    assert line.startswith("::warning file=somewhere/odd")
    assert line.endswith("bad%0Athing")


def test_github_is_empty_when_there_is_nothing_to_say():
    assert format_github([BLOCKED, ACTIVE]) == ""


# --- markdown --------------------------------------------------------------


def test_markdown_lists_ready_and_blocked_connectors():
    out = format_markdown([READY, BLOCKED, ACTIVE])

    assert "`external-import/foo`" in out
    assert "connector-flags apply external-import/foo" in out
    assert "`external-import/bar`" in out
    assert "**C5** dependencies: pydantic missing" in out
    assert "add it" in out
    assert "external-import/baz" not in out  # already active: nothing to advise
    assert "—" not in out  # no em dash


def test_markdown_does_not_detail_passing_criteria():
    out = format_markdown([BLOCKED])

    assert "**C1**" not in out


def test_markdown_is_empty_without_reports():
    assert format_markdown([]) == ""
    assert format_markdown([ACTIVE]) == ""


# --- text and json ---------------------------------------------------------


def test_text_shows_status_and_failed_criteria():
    out = format_text([READY, BLOCKED, ACTIVE, ERROR])

    assert "external-import/foo: manager_supported: activatable" in out
    assert "external-import/bar: manager_supported: blocked" in out
    assert "C5 dependencies: pydantic missing" in out
    assert "hint: add it" in out
    assert "external-import/baz: manager_supported: already active" in out
    assert "somewhere/odd: manager_supported: error: bad" in out


def test_json_round_trips_the_reports():
    data = json.loads(format_json([BLOCKED]))

    assert data == [
        {
            "connector": "external-import/bar",
            "flag": "manager_supported",
            "status": "blocked",
            "message": "",
            "criteria": [
                {
                    "id": "C1",
                    "name": "manifest",
                    "passed": True,
                    "reason": "",
                    "hint": None,
                    "blocking": True,
                },
                {
                    "id": "C5",
                    "name": "dependencies",
                    "passed": False,
                    "reason": "pydantic missing",
                    "hint": "add it",
                    "blocking": True,
                },
            ],
        }
    ]


# --- advisory criteria -----------------------------------------------------


def test_text_shows_a_note_for_a_failing_advisory_criterion():
    out = format_text([READY_WITH_NOTE])

    assert "external-import/noted: manager_supported: activatable" in out
    assert "  note C9 tests: no tests" in out
    assert "    hint: add tests" in out


def test_markdown_lists_advisory_criteria_under_a_ready_connector():
    out = format_markdown([READY_WITH_NOTE])

    assert "connector-flags apply external-import/noted" in out
    assert "Not required yet" in out
    assert "**C9** tests: no tests" in out
    assert "Not ready yet" not in out


def test_markdown_does_not_count_an_advisory_criterion_as_blocking():
    blocked = _report(FlagStatus.BLOCKED, "external-import/b", outcomes=[FAIL, NOTE])

    out = format_markdown([blocked])

    assert "1 criterion to fix" in out
    assert "**C9**" not in out


def test_json_tells_which_criteria_are_blocking():
    (entry,) = json.loads(format_json([READY_WITH_NOTE]))

    assert [(c["id"], c["blocking"]) for c in entry["criteria"]] == [
        ("C1", True),
        ("C9", False),
    ]


def test_github_notice_is_unchanged_by_advisory_criteria():
    assert format_github([READY_WITH_NOTE]) == format_github(
        [_report(FlagStatus.ACTIVATABLE, "external-import/noted", outcomes=[PASS])]
    )


# --- regressions (flag on, criteria no longer hold) -------------------------


def test_github_warns_about_a_regression_on_the_manifest():
    (line,) = format_github([REGRESSED]).splitlines()

    assert line.startswith(
        "::warning file=external-import/broken/__metadata__/connector_manifest.json,"
    )
    assert "manager_supported is on but required criteria fail" in line
    assert "C5" in line and "pydantic missing" in line
    assert "connector-flags check external-import/broken" in line


def test_markdown_has_a_section_for_regressions():
    out = format_markdown([REGRESSED])

    assert "Active but no longer meeting the criteria" in out
    assert "`external-import/broken`" in out
    assert "1 criterion now failing" in out
    assert "**C5** dependencies: pydantic missing (hint: add it)" in out
    assert "Ready to enable" not in out


def test_markdown_keeps_regressions_apart_from_ready_connectors():
    out = format_markdown([READY, REGRESSED])

    assert out.index("Ready to enable") < out.index("Active but no longer")


def test_text_shows_the_failing_criteria_of_a_regression():
    out = format_text([REGRESSED])

    assert "external-import/broken: manager_supported: regressed" in out
    assert "  C5 dependencies: pydantic missing" in out
    assert "    hint: add it" in out


def test_text_hides_advisory_notes_for_active_flags():
    active_with_note = _report(
        FlagStatus.ALREADY_ACTIVE, "external-import/a", outcomes=[PASS, NOTE]
    )
    regressed_with_note = _report(
        FlagStatus.REGRESSED, "external-import/r", outcomes=[FAIL, NOTE]
    )

    out = format_text([active_with_note, regressed_with_note])

    assert "note" not in out


def test_json_status_for_a_regression():
    (entry,) = json.loads(format_json([REGRESSED]))

    assert entry["status"] == "regressed"
