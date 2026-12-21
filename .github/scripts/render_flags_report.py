#!/usr/bin/env python3
"""
Turn the JSON of one `connector-flags check --format json` run into what the
advisory workflow publishes: GitHub annotations (stdout), a job summary and the
text of the sticky PR comment.

The reports are rebuilt from the JSON and given to the formatters of the
connector-flags package, so the output is the one `check --format github` and
`--format markdown` print, without running the checks again.

Usage: render_flags_report.py flags.json --summary FILE --suggestions FILE
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
for package in ("connector_flags", "connector_linter"):
    sys.path.insert(0, str(REPO_ROOT / "shared" / "tools" / package))

from connector_flags.formatters import format_github, format_markdown  # noqa: E402
from connector_flags.models import (  # noqa: E402
    CriterionOutcome,
    FlagReport,
    FlagStatus,
)

# What is worth a comment on the PR: a connector that can enable a flag, and a flag
# that is on but no longer meets its required criteria.
SUGGESTED = {FlagStatus.ACTIVATABLE, FlagStatus.REGRESSED}


def load_reports(path: Path) -> list[FlagReport]:
    """Rebuild the FlagReport objects that `check --format json` serialized."""
    return [
        FlagReport(
            connector=Path(item["connector"]),
            flag=item["flag"],
            status=FlagStatus(item["status"]),
            outcomes=[
                CriterionOutcome(
                    c["id"],
                    c["name"],
                    c["passed"],
                    c["reason"],
                    c["hint"],
                    c["blocking"],
                )
                for c in item["criteria"]
            ],
            message=item["message"],
        )
        for item in json.loads(path.read_text(encoding="utf-8"))
    ]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--summary", type=Path, required=True)
    parser.add_argument("--suggestions", type=Path, required=True)
    args = parser.parse_args()

    reports = load_reports(args.report)

    annotations = format_github(reports)
    if annotations:
        print(annotations)

    with args.summary.open("a", encoding="utf-8") as summary:
        summary.write(format_markdown(reports))
    args.suggestions.write_text(
        format_markdown([r for r in reports if r.status in SUGGESTED]),
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
