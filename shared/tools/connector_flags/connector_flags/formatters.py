"""Output formatters for flag reports.

Each formatter takes the reports and returns a string, empty when there is
nothing to say. The CLI decides what to do with an empty string.
"""

import json
from pathlib import Path

from connector_flags.models import FlagReport, FlagStatus

_MANIFEST = Path("__metadata__") / "connector_manifest.json"


def _manifest_path(report: FlagReport) -> str:
    return (report.connector / _MANIFEST).as_posix()


def _apply_command(report: FlagReport) -> str:
    return f"connector-flags apply {report.connector.as_posix()}"


# ---------------------------------------------------------------------------
# text
# ---------------------------------------------------------------------------


def format_text(reports: list[FlagReport]) -> str:
    """Human-readable lines, with the failed criteria under blocked flags."""
    lines: list[str] = []
    for report in reports:
        head = f"{report.connector.as_posix()}: {report.flag}: {report.status.value}"
        if report.message:
            head += f": {' '.join(report.message.split())}"
        lines.append(head)
        for outcome in report.failed:
            lines.append(f"  {outcome.id} {outcome.name}: {outcome.reason}")
            if outcome.hint:
                lines.append(f"    hint: {outcome.hint}")
        if report.status in (FlagStatus.ACTIVATABLE, FlagStatus.BLOCKED):
            for outcome in report.advisories:
                lines.append(f"  note {outcome.id} {outcome.name}: {outcome.reason}")
                if outcome.hint:
                    lines.append(f"    hint: {outcome.hint}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# json
# ---------------------------------------------------------------------------


def format_json(reports: list[FlagReport]) -> str:
    """One object per report, with every evaluated criterion."""
    return json.dumps(
        [
            {
                "connector": report.connector.as_posix(),
                "flag": report.flag,
                "status": report.status.value,
                "message": report.message,
                "criteria": [
                    {
                        "id": outcome.id,
                        "name": outcome.name,
                        "passed": outcome.passed,
                        "reason": outcome.reason,
                        "hint": outcome.hint,
                        "blocking": outcome.blocking,
                    }
                    for outcome in report.outcomes
                ],
            }
            for report in reports
        ],
        indent=2,
    )


# ---------------------------------------------------------------------------
# github
# ---------------------------------------------------------------------------


def _escape_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(value: str) -> str:
    return _escape_data(value).replace(":", "%3A").replace(",", "%2C")


def format_github(reports: list[FlagReport]) -> str:
    """GitHub Actions workflow commands.

    Only what is actionable is annotated: a ``::notice`` on the manifest of a
    connector that can enable a flag, a ``::warning`` on a flag that is on but no
    longer meets its criteria, and a ``::warning`` when the tool itself failed. Blocked connectors stay silent, because most legacy connectors are
    blocked and an annotation on each would only be noise. The markdown
    formatter lists them.
    """
    lines: list[str] = []
    for report in reports:
        file = _escape_property(_manifest_path(report))
        connector = report.connector.as_posix()
        if report.status is FlagStatus.ACTIVATABLE:
            title = _escape_property(f"{report.flag} can be enabled")
            message = _escape_data(
                f"{connector} meets the required {report.flag} criteria. "
                f"Enable it with: {_apply_command(report)}"
            )
            lines.append(f"::notice file={file},title={title}::{message}")
        elif report.status is FlagStatus.REGRESSED:
            title = _escape_property(f"{report.flag} is on but required criteria fail")
            failing = "; ".join(f"{o.id} {o.reason}" for o in report.failed)
            message = _escape_data(
                f"{connector}: {report.flag} is on but {len(report.failed)} required "
                f"criteria no longer hold ({failing}). "
                f"See: connector-flags check {connector}"
            )
            lines.append(f"::warning file={file},title={title}::{message}")
        elif report.status is FlagStatus.ERROR:
            title = _escape_property(f"{report.flag} could not be checked")
            message = _escape_data(f"{connector}: {report.message}")
            lines.append(f"::warning file={file},title={title}::{message}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# markdown
# ---------------------------------------------------------------------------


def format_markdown(reports: list[FlagReport]) -> str:
    """Markdown for a job summary or a pull request comment.

    Already active flags that still meet their criteria are left out: there is
    nothing to advise.
    """
    ready = [r for r in reports if r.status is FlagStatus.ACTIVATABLE]
    blocked = [r for r in reports if r.status is FlagStatus.BLOCKED]
    regressed = [r for r in reports if r.status is FlagStatus.REGRESSED]
    errors = [r for r in reports if r.status is FlagStatus.ERROR]
    if not (ready or blocked or regressed or errors):
        return ""

    out = ["### Connector flags", ""]

    if ready:
        out += ["#### Ready to enable", ""]
        for report in ready:
            out.append(
                f"- `{report.connector.as_posix()}` meets the required `{report.flag}` "
                f"criteria. Enable it with `{_apply_command(report)}`."
            )
            if report.advisories:
                out.append("  - Not required yet, worth fixing:")
                for outcome in report.advisories:
                    detail = f"    - **{outcome.id}** {outcome.name}: {outcome.reason}"
                    if outcome.hint:
                        detail += f" (hint: {outcome.hint})"
                    out.append(detail)
        out.append("")

    if regressed:
        out += ["#### Active but no longer meeting the criteria", ""]
        for report in regressed:
            count = len(report.failed)
            noun = "criterion" if count == 1 else "criteria"
            out.append(
                f"- `{report.connector.as_posix()}`: `{report.flag}` is on, "
                f"{count} {noun} now failing"
            )
            for outcome in report.failed:
                detail = f"  - **{outcome.id}** {outcome.name}: {outcome.reason}"
                if outcome.hint:
                    detail += f" (hint: {outcome.hint})"
                out.append(detail)
        out.append("")

    if blocked:
        out += ["#### Not ready yet", ""]
        for report in blocked:
            count = len(report.failed)
            noun = "criterion" if count == 1 else "criteria"
            out.append(
                f"- `{report.connector.as_posix()}`: `{report.flag}`, "
                f"{count} {noun} to fix"
            )
            for outcome in report.failed:
                detail = f"  - **{outcome.id}** {outcome.name}: {outcome.reason}"
                if outcome.hint:
                    detail += f" (hint: {outcome.hint})"
                out.append(detail)
        out.append("")

    if errors:
        out += ["#### Could not be checked", ""]
        for report in errors:
            message = " ".join(report.message.split())
            out.append(f"- `{report.connector.as_posix()}`: `{report.flag}`: {message}")
        out.append("")

    return "\n".join(out).rstrip() + "\n"
