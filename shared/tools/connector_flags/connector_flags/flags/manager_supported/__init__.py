"""The ``manager_supported`` flag.

A connector is manager-supported when its configuration is validated by
Pydantic settings built on connectors-sdk and it ships a generated config
schema. The criteria live in ``criteria.py``. After the flag is written,
``post_activate`` generates that schema with ``mise run gs`` and the write is
undone if generation fails.
"""

import subprocess

from connector_flags.flags.manager_supported._helpers import find_repo_root
from connector_flags.flags.manager_supported.criteria import CRITERIA
from connector_flags.registry import FlagDefinition, FlagRegistry, PostActivateError
from connector_linter.models import ConnectorContext

_OUTPUT_TAIL_LINES = 15


@FlagRegistry.register
class ManagerSupported(FlagDefinition):
    key = "manager_supported"
    description = (
        "Configuration validated by connectors-sdk Pydantic settings, "
        "with a generated config schema."
    )
    criteria = CRITERIA

    def post_activate(self, ctx: ConnectorContext) -> bool:
        """Generate the config schema with ``mise run gs <path>``.

        ``mise run gs`` refuses a connector whose flag is not already true, which
        is why this runs after the write. It also proves what the static criteria
        cannot: that ``ConnectorSettings`` imports and produces a schema.
        """
        root = find_repo_root(ctx.path)
        if root is None:
            raise PostActivateError(
                "Cannot find the repository root (no .git or .jj above the "
                "connector) to run `mise run gs`"
            )
        relative = ctx.path.relative_to(root.resolve()).as_posix()
        command = ["mise", "run", "gs", relative]
        try:
            completed = subprocess.run(
                command, cwd=root, capture_output=True, text=True, check=False
            )
        except FileNotFoundError as err:
            raise PostActivateError(
                "`mise` was not found on PATH. Install mise, or rerun with "
                f"--no-post-activate and run `mise run gs {relative}` yourself"
            ) from err
        if completed.returncode != 0:
            output = (completed.stderr or completed.stdout or "").strip()
            tail = "\n".join(output.splitlines()[-_OUTPUT_TAIL_LINES:])
            raise PostActivateError(
                f"`mise run gs {relative}` exited with {completed.returncode}"
                + (f":\n{tail}" if tail else "")
            )
        return True
