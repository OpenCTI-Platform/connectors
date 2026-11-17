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
FAIL = CriterionOutcome("C5", "dependencies", False, "pydantic missing", "add it")

READY = _report(FlagStatus.ACTIVATABLE, outcomes=[PASS])
BLOCKED = _report(FlagStatus.BLOCKED, "external-import/bar", outcomes=[PASS, FAIL])
ACTIVE = _report(FlagStatus.ALREADY_ACTIVE, "external-import/baz")
ERROR = _report(FlagStatus.ERROR, "somewhere/odd", message="bad\nthing")


# --- github ----------------------------------------------------------------


def test_github_emits_a_notice_on_the_manifest_for_activatable_only():
    out = format_github([READY, BLOCKED, ACTIVE])

    assert out.splitlines() == [
        "::notice file=external-import/foo/__metadata__/connector_manifest.json,"
        "title=manager_supported can be enabled::"
        "external-import/foo meets every manager_supported criterion. "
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
                },
                {
                    "id": "C5",
                    "name": "dependencies",
                    "passed": False,
                    "reason": "pydantic missing",
                    "hint": "add it",
                },
            ],
        }
    ]
