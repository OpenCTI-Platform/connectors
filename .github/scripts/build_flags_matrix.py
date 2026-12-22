#!/usr/bin/env python3
"""
Select the connectors the advisory connector-flags workflow looks at.

A connector is selected when the PR changed it and at least one registered flag
is a boolean in its manifest. A flag at `false` may be ready to enable, and a flag
at `true` may no longer meet its criteria (a regression), so both are worth a
look. There is no matrix: the checks are static and fast, so a single job handles every
selected connector.

The registered flags come from the connector-flags package itself, imported
from its sources, so adding a flag needs no change here and no install step in
the detection job.

Shared git/manifest/output helpers live in _matrix_common.py.
"""

import re
import sys
from pathlib import Path

import _matrix_common as common

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS = REPO_ROOT / "shared" / "tools"

# The next job splits the selected paths on whitespace in a shell, so only plain
# path characters are accepted: no whitespace, no glob characters, no quotes.
SAFE_PATH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")

# Changes to any of these can change what the tool says, so its tests must run.
TEST_TRIGGERS = (
    "shared/tools/connector_flags",
    "shared/tools/connector_linter",
    ".github/scripts/_matrix_common.py",
    ".github/scripts/build_flags_matrix.py",
)


def registered_flag_keys() -> list[str]:
    """Manifest keys of every registered flag, read from the package sources."""
    for package in ("connector_flags", "connector_linter"):
        path = str(TOOLS / package)
        if path not in sys.path:
            sys.path.insert(0, path)

    from connector_flags.registry import FlagRegistry
    from connector_flags.runner import discover_flags

    discover_flags()
    return list(FlagRegistry.get_all())


def candidates(keys: list[str]) -> list[Path]:
    """Connectors with at least one of `keys` set to a boolean in their manifest."""
    found = []
    for connector_root in common.discover_connector_roots():
        manifest = common.load_manifest(connector_root)
        if isinstance(manifest, dict) and any(
            isinstance(manifest.get(k), bool) for k in keys
        ):
            found.append(connector_root)
    return found


def select(roots: list[Path], base_commit: str | None) -> list[Path]:
    """Keep the connectors changed since `base_commit` (all when it is None)."""
    if base_commit is None:
        return roots
    return [r for r in roots if common.has_changes(base_commit, str(r))]


def main() -> None:
    base_commit = common.get_base_commit()
    keys = registered_flag_keys()
    print(f"Registered flags: {', '.join(keys)}")

    roots = candidates(keys)
    print(f"Connectors with a flag to check: {len(roots)}")
    selected = select(roots, base_commit)

    # The paths are passed to the next job as one space-separated string and
    # split by the shell, so a path that is not plain is left out.
    paths = []
    for root in selected:
        if not SAFE_PATH.match(str(root)):
            print(f"Skipping '{root}': the path has characters the shell could expand.")
            continue
        paths.append(str(root))
    print(f"Connectors selected for this run: {len(paths)}")

    common.write_output("has_connectors", "true" if paths else "false")
    common.write_output("connector_count", str(len(paths)))
    common.write_output("connector_paths", " ".join(paths))

    run_tests = base_commit is None or common.has_changes(base_commit, *TEST_TRIGGERS)
    common.write_output("run_tests", "true" if run_tests else "false")


if __name__ == "__main__":
    main()
