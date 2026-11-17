"""CLI entry point for connector-flags."""

import sys
from collections.abc import Callable
from pathlib import Path

import click
from connector_flags import __version__
from connector_flags.formatters import (
    format_github,
    format_json,
    format_markdown,
    format_text,
)
from connector_flags.models import FlagReport, FlagStatus
from connector_flags.registry import FlagDefinition, FlagRegistry
from connector_flags.runner import apply_flag, discover_flags, evaluate_flag

_FORMATTERS: dict[str, Callable[[list[FlagReport]], str]] = {
    "text": format_text,
    "json": format_json,
    "github": format_github,
    "markdown": format_markdown,
}

_FAILED_STATUSES = {FlagStatus.BLOCKED, FlagStatus.ROLLED_BACK, FlagStatus.ERROR}


@click.group()
@click.version_option(version=__version__, prog_name="connector-flags")
def cli() -> None:
    """OpenCTI connector flags.

    Checks the criteria of a manifest flag such as manager_supported, then
    turns it on. A flag is only ever turned on, never off.
    """


def _select_flags(names: tuple[str, ...]) -> list[FlagDefinition]:
    """Resolve --flag values, or every registered flag when none is given."""
    discover_flags()
    registered = FlagRegistry.get_all()
    if not names:
        return list(registered.values())
    unknown = [name for name in names if name not in registered]
    if unknown:
        raise click.BadParameter(
            f"Unknown flag '{unknown[0]}'. Available: {', '.join(registered) or 'none'}",
            param_hint="--flag",
        )
    return [registered[name] for name in dict.fromkeys(names)]


_flag_option = click.option(
    "--flag",
    "flag_names",
    multiple=True,
    help="Flag to handle (repeatable). Default: every registered flag.",
)
_paths_argument = click.argument(
    "paths",
    nargs=-1,
    required=True,
    type=click.Path(exists=True, file_okay=False, path_type=Path),
)


@cli.command()
@_paths_argument
@_flag_option
@click.option(
    "--format",
    "output_format",
    type=click.Choice(list(_FORMATTERS)),
    default="text",
    help="Output format.",
)
@click.option(
    "--only-activatable",
    is_flag=True,
    default=False,
    help="Report only the connectors that can enable a flag.",
)
@click.option(
    "--only-regressed",
    is_flag=True,
    default=False,
    help="Report only the flags that are on but no longer meet their criteria. "
    "Combined with --only-activatable, report both.",
)
@click.option(
    "--schema-generation-only",
    is_flag=True,
    default=False,
    help="For a flag that is already on, check only the criteria that decide "
    "whether its config schema can still be generated. Flags that are off "
    "always get the full check.",
)
def check(
    paths: tuple[Path, ...],
    flag_names: tuple[str, ...],
    output_format: str,
    only_activatable: bool,
    only_regressed: bool,
    schema_generation_only: bool,
) -> None:
    """Report which flags each connector can enable, and which no longer hold.

    For every PATH (a connector directory) and every flag, says whether the
    flag is activatable, and otherwise which criteria fail and how to fix
    them. A flag that is already on is checked too: it is reported as
    regressed when a required criterion no longer holds. Nothing is ever
    written, and the exit code is always 0: this is advice, not a gate.
    """
    flags = _select_flags(flag_names)
    reports = [
        evaluate_flag(path, flag, schema_generation_only=schema_generation_only)
        for path in paths
        for flag in flags
    ]
    if only_activatable or only_regressed:
        wanted = set()
        if only_activatable:
            wanted.add(FlagStatus.ACTIVATABLE)
        if only_regressed:
            wanted.add(FlagStatus.REGRESSED)
        reports = [r for r in reports if r.status in wanted]

    output = _FORMATTERS[output_format](reports)
    if output:
        click.echo(output)


@cli.command()
@_paths_argument
@_flag_option
@click.option(
    "--no-post-activate",
    is_flag=True,
    default=False,
    help="Skip the step that runs right after the flag is written.",
)
def apply(
    paths: tuple[Path, ...],
    flag_names: tuple[str, ...],
    no_post_activate: bool,
) -> None:
    """Enable the flags each connector qualifies for. Local use.

    Writes ``"<flag>": true`` in the manifest of every PATH whose criteria
    are met, then runs the flag's post-activation step (for manager_supported,
    ``mise run gs``) and undoes the write if that step fails. A flag already on
    is never touched, whatever its criteria say.

    Exits 1 when a flag named with --flag could not be enabled.
    """
    flags = _select_flags(flag_names)
    reports = [
        apply_flag(path, flag, run_post_activate=not no_post_activate)
        for path in paths
        for flag in flags
    ]

    output = format_text(reports)
    if output:
        click.echo(output)

    if flag_names and any(r.status in _FAILED_STATUSES for r in reports):
        sys.exit(1)


@cli.command(name="list")
def list_flags() -> None:
    """List the registered flags and their criteria."""
    discover_flags()
    flags = FlagRegistry.get_all()
    if not flags:
        click.echo("No flags registered yet.")
        return

    for key, flag in flags.items():
        suffix = " (runs a step after activation)" if flag.has_post_activate else ""
        click.echo(f"{key}{suffix}")
        click.echo(f"  {flag.description}")
        for criterion in flag.criteria:
            click.echo(f"  {criterion.id:<4} {criterion.name}")


if __name__ == "__main__":
    cli()
