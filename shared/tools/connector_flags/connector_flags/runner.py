"""Runner: discovers flags, evaluates their criteria, activates them."""

import importlib
import pkgutil
from pathlib import Path
from types import ModuleType

from connector_flags import flags as flags_package
from connector_flags.manifest import (
    ManifestError,
    activate_flag,
    restore_manifest,
)
from connector_flags.models import (
    CriterionOutcome,
    FlagReport,
    FlagStatus,
)
from connector_flags.registry import FlagDefinition, PostActivateError
from connector_linter.models import ConnectorContext

MANIFEST_RELATIVE_PATH = Path("__metadata__") / "connector_manifest.json"

_FLAGS_DISCOVERED = False


def discover_flags(package: ModuleType | None = None) -> None:
    """Import every flag module of ``package`` so that it registers itself.

    Without an argument, walks ``connector_flags.flags`` once per process.
    Modules whose name starts with an underscore are private helpers and are
    skipped.
    """
    global _FLAGS_DISCOVERED
    default = package is None
    if default:
        if _FLAGS_DISCOVERED:
            return
        package = flags_package

    for _finder, module_name, _is_pkg in pkgutil.walk_packages(
        package.__path__, prefix=f"{package.__name__}."
    ):
        if module_name.rsplit(".", 1)[-1].startswith("_"):
            continue
        importlib.import_module(module_name)

    if default:
        _FLAGS_DISCOVERED = True


def _error(connector: Path, flag: FlagDefinition, message: str) -> FlagReport:
    return FlagReport(connector, flag.key, FlagStatus.ERROR, message=message)


def _is_active(ctx: ConnectorContext, flag: FlagDefinition) -> bool:
    return isinstance(ctx.manifest, dict) and ctx.manifest.get(flag.key) is True


def _evaluate(
    connector: Path,
    ctx: ConnectorContext,
    flag: FlagDefinition,
    schema_generation_only: bool = False,
) -> FlagReport:
    active = _is_active(ctx, flag)
    # The subset only applies to a flag that is already on, where a regression is
    # looked for. "Activatable" must always mean that every required criterion holds.
    subset = schema_generation_only and active

    outcomes: list[CriterionOutcome] = []
    for criterion in flag.criteria:
        if subset and not criterion.schema_generation:
            continue
        try:
            result = criterion.func(ctx)
        except Exception as err:
            outcomes.append(
                CriterionOutcome(
                    criterion.id,
                    criterion.name,
                    False,
                    f"Criterion raised {type(err).__name__}: {err}",
                    blocking=criterion.blocking,
                )
            )
            continue
        outcomes.append(
            CriterionOutcome(
                criterion.id,
                criterion.name,
                result.passed,
                result.reason,
                result.hint,
                criterion.blocking,
            )
        )

    failing = any(not o.passed and o.blocking for o in outcomes)
    if active:
        status = FlagStatus.REGRESSED if failing else FlagStatus.ALREADY_ACTIVE
    else:
        status = FlagStatus.BLOCKED if failing else FlagStatus.ACTIVATABLE
    return FlagReport(connector, flag.key, status, outcomes)


def evaluate_flag(
    connector: Path, flag: FlagDefinition, schema_generation_only: bool = False
) -> FlagReport:
    """Read-only: say whether ``flag`` can be enabled on ``connector``.

    A flag that is already ``true`` has its criteria evaluated too, to catch a
    regression: it is ``REGRESSED`` when a required criterion no longer holds,
    ``ALREADY_ACTIVE`` otherwise. Nothing is ever written. With
    ``schema_generation_only``, an active flag is checked against the criteria
    that decide whether its config schema can still be generated.
    """
    try:
        ctx = ConnectorContext.load(connector)
    except ValueError as err:
        return _error(connector, flag, str(err))
    return _evaluate(connector, ctx, flag, schema_generation_only)


def apply_flag(
    connector: Path, flag: FlagDefinition, run_post_activate: bool = True
) -> FlagReport:
    """Enable ``flag`` on ``connector`` when its criteria are met.

    The manifest is written first, then ``post_activate`` runs. If the hook
    returns False, raises, or is interrupted, the exact original bytes are
    restored. That undoes this call's own write; it never turns off a flag
    that was already on, because an active flag is returned untouched.
    """
    try:
        ctx = ConnectorContext.load(connector)
    except ValueError as err:
        return _error(connector, flag, str(err))

    # An active flag is never touched, whatever its criteria say: a regression is
    # reported by `check`, and fixing it is a decision for a person.
    if _is_active(ctx, flag):
        return FlagReport(connector, flag.key, FlagStatus.ALREADY_ACTIVE)

    report = _evaluate(connector, ctx, flag)
    if report.status is not FlagStatus.ACTIVATABLE:
        return report

    manifest_path = ctx.path / MANIFEST_RELATIVE_PATH
    try:
        activation = activate_flag(manifest_path, flag.key)
    except ManifestError as err:
        report.status = FlagStatus.ERROR
        report.message = str(err)
        return report

    if not (run_post_activate and flag.has_post_activate):
        report.status = FlagStatus.ACTIVATED
        return report

    succeeded = False
    failure = "the post-activation step failed"
    try:
        succeeded = bool(flag.post_activate(ctx))
    except PostActivateError as err:
        failure = f"the post-activation step failed: {err}"
    except Exception as err:
        failure = f"the post-activation step raised {type(err).__name__}: {err}"
    finally:
        if not succeeded:
            restore_manifest(manifest_path, activation.original)

    if succeeded:
        report.status = FlagStatus.ACTIVATED
    else:
        report.status = FlagStatus.ROLLED_BACK
        report.message = f"Manifest restored: {failure}"
    return report
