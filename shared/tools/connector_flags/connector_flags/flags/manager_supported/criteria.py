"""The manager_supported criteria, one function each.

They are the final state of the manager-supported migration procedure
(``.claude/skills/connector-manager-supported-migration/references/procedure.md``).
All of them are static, so no virtualenv is needed and the advisory CI job can
run them. What a static check cannot prove, that ``ConnectorSettings`` really
imports and generates a schema, is proven locally by ``post_activate``.

Every function takes a ``ConnectorContext`` and returns a ``CriterionResult``
with a reason and a hint when it fails.

Two of them (MS5, MS11) decide whether the config schema can still be generated.
They are tagged ``schema_generation=True``, so that
``connector-flags check --schema-generation-only`` can look for a regression on a
connector that is already manager-supported without the noise of the rest.

Only what the flag cannot work without blocks: the manifest key (MS1), the
dependency and the settings export that the schema generator needs (MS5, MS11),
and a connector id that no other connector uses (MS13). Everything else is
advisory: it is still evaluated and reported as a note, but it never keeps a flag
off and never marks an active one regressed. That includes the heuristics that
read the code (MS2, MS9, MS14) and the ones that describe good practice or the
ideal end state of a migration (MS3, MS4, MS6, MS7, MS8, MS10, MS12). Keeping
the blocking set to checks that mirror a real requirement is what keeps a false
positive from blocking a connector. To make one required, set ``blocking=True``
in ``CRITERIA`` at the bottom of this file.
"""

import ast
import json
import re
import uuid
from pathlib import Path

from connector_flags.flags.manager_supported._helpers import (
    class_index,
    exported_names,
    field_default,
    find_field,
    find_repo_root,
    inherits_from,
    local_mro,
    name_of,
    uuid_locations,
)
from connector_flags.models import Criterion, CriterionResult
from connector_linter.checks._sdk_bases import SDK_CONNECTOR_CONFIG_BASE_NAMES
from connector_linter.models import ConnectorContext, ConnectorType, Severity
from connector_linter.runner import run_checks

KEY = "manager_supported"
PROCEDURE = "the manager-supported migration procedure"

MANIFEST = Path("__metadata__") / "connector_manifest.json"

SETTINGS_TESTS = Path("tests/tests_connector/test_settings.py")
SETTINGS_TEST_NAMES = (
    "test_settings_should_accept_valid_input",
    "test_settings_should_apply_defaults",
    "test_settings_should_default_connector_id",
    "test_settings_should_raise_when_invalid_input",
)
MAIN_TESTS = Path("tests/test_main.py")
MAIN_TEST_NAMES = (
    "test_connector_settings_is_instantiated",
    "test_opencti_connector_helper_is_instantiated",
    "test_connector_is_instantiated",
)


def _ok() -> CriterionResult:
    return CriterionResult(True)


def _fail(reason: str, hint: str) -> CriterionResult:
    return CriterionResult(False, reason, hint)


def _rel(path: Path) -> str:
    return path.as_posix()


# ---------------------------------------------------------------------------
# MS1: manifest
# ---------------------------------------------------------------------------


def manifest_flag(ctx: ConnectorContext) -> CriterionResult:
    """The manifest exists and holds a boolean ``manager_supported``."""
    path = ctx.path / MANIFEST
    hint = f'Add "{KEY}": false to {_rel(MANIFEST)}; the tool turns it on.'
    if not path.is_file():
        return _fail(f"No {_rel(MANIFEST)}", "Create the connector manifest.")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as err:
        return _fail(f"{_rel(MANIFEST)} is not valid JSON: {err}", hint)
    if not isinstance(data, dict):
        return _fail(f"{_rel(MANIFEST)} is not a JSON object", hint)
    if KEY not in data:
        return _fail(f'The "{KEY}" key is missing from {_rel(MANIFEST)}', hint)
    if not isinstance(data[KEY], bool):
        return _fail(
            f'"{KEY}" in {_rel(MANIFEST)} is not a boolean (found {data[KEY]!r})', hint
        )
    return _ok()


# ---------------------------------------------------------------------------
# MS2 to MS4: connector-linter checks
# ---------------------------------------------------------------------------


def _linter_criterion(
    ctx: ConnectorContext, code: str, blocking: frozenset[Severity]
) -> CriterionResult:
    """Run one linter check and fail on any finding of a blocking severity.

    A check that returns nothing never counts as a pass: it was renamed,
    ignored in a pyproject.toml, or suppressed with ``# noqa``.
    """
    results = [r for r in run_checks(ctx.path, select=[code]) if r.code == code]
    if not results:
        return _fail(
            f"{code} returned no result (renamed, ignored in a pyproject.toml, "
            "or suppressed with noqa)",
            f"Run `connector-linter check <path> --select {code} -v`.",
        )
    bad = [r for r in results if r.severity in blocking]
    if not bad:
        return _ok()
    first = bad[0]
    where = ""
    if first.file_path is not None:
        try:
            where = f" ({_rel(first.file_path.relative_to(ctx.path))}"
        except ValueError:
            where = f" ({_rel(first.file_path)}"
        where += f":{first.line})" if first.line else ")"
    more = f" (+{len(bad) - 1} more)" if len(bad) > 1 else ""
    return _fail(
        f"{code}: {first.message}{where}{more}",
        first.suggestion or f"Run `connector-linter check <path> --select {code}`.",
    )


def linter_sdk_settings(ctx: ConnectorContext) -> CriterionResult:
    """VC305: the connector has a settings implementation, not legacy config.

    Only an ERROR fails (legacy ``get_config_variable``, or no settings at all).
    The WARNING for a custom pydantic ``BaseSettings`` is accepted: many connectors
    that are already manager-supported use one. Stricter form: also fail on a
    WARNING, which requires a connectors-sdk base class.
    """
    return _linter_criterion(ctx, "VC305", frozenset({Severity.ERROR}))


def linter_settings_tests(ctx: ConnectorContext) -> CriterionResult:
    """VC325: minimal settings tests exist. Only an ERROR fails."""
    return _linter_criterion(ctx, "VC325", frozenset({Severity.ERROR}))


def linter_config_samples(ctx: ConnectorContext) -> CriterionResult:
    """VC104: config samples exist and follow the conventions. Only an ERROR fails."""
    return _linter_criterion(ctx, "VC104", frozenset({Severity.ERROR}))


# ---------------------------------------------------------------------------
# MS5: dependencies
# ---------------------------------------------------------------------------

# The rule `mise run gs` applies (generate_config_schema.sh) and that
# `has_config_schema_deps` in .github/scripts/_matrix_common.py mirrors: the
# schema cannot be generated unless the shallowest requirements.txt mentions
# pydantic-settings or connectors-sdk, or the shallowest pyproject.toml mentions
# connectors-sdk. The match is a plain, case-sensitive text search, like grep.
_GENERATOR_DEPS_RE = re.compile(r"pydantic-settings|connectors-sdk")


def _shallowest(root: Path, filename: str) -> Path | None:
    # Same rule as `find_shallowest_file` in generate_config_schema.sh and
    # `_find_shallowest_file` in .github/scripts/_matrix_common.py, so the
    # criterion reads the file the schema generator reads.
    matches = sorted(root.rglob(filename), key=lambda p: len(p.parts))
    return matches[0] if matches else None


def _read(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def dependencies(ctx: ConnectorContext) -> CriterionResult:
    """The schema generator can find ``connectors-sdk`` or ``pydantic-settings``.

    Without it ``mise run gs`` exits 1 and the connector's CI job stays red. The
    stricter form of this criterion, both ``connectors-sdk`` and ``pydantic``
    declared as requirements, is what the migration procedure writes.
    """
    requirements = _read(_shallowest(ctx.path, "requirements.txt"))
    if requirements is not None and _GENERATOR_DEPS_RE.search(requirements):
        return _ok()
    pyproject = _read(_shallowest(ctx.path, "pyproject.toml"))
    if pyproject is not None and "connectors-sdk" in pyproject:
        return _ok()
    return _fail(
        "Neither connectors-sdk nor pydantic-settings is declared in the "
        "shallowest requirements.txt (connectors-sdk for pyproject.toml)",
        "Add to src/requirements.txt: `pydantic >=2.8.2, <3` and "
        "`connectors-sdk @ git+https://github.com/OpenCTI-Platform/connectors.git"
        "@master#subdirectory=connectors-sdk`.",
    )


# ---------------------------------------------------------------------------
# MS6: normalized config files
# ---------------------------------------------------------------------------

_SAMPLE_FILES = (
    "docker-compose.yml",
    ".env.sample",
    "config.yml.sample",
    "src/config.yml.sample",
)


def config_files(ctx: ConnectorContext) -> CriterionResult:
    """``docker-compose.yml`` (not ``.yaml``), and no ``CONNECTOR_TYPE`` anywhere.

    Procedure step 1. The SDK sets the connector type. The ``type:`` key of a
    ``config.yml.sample`` is not ``CONNECTOR_TYPE`` and is left alone: the
    connector templates keep it.
    """
    if (ctx.path / "docker-compose.yaml").exists():
        return _fail(
            "docker-compose.yaml uses the .yaml extension",
            "Rename it to docker-compose.yml (procedure step 1).",
        )
    if not (ctx.path / "docker-compose.yml").is_file():
        return _fail(
            "No docker-compose.yml",
            "Add a docker-compose.yml listing every environment variable.",
        )
    for name in _SAMPLE_FILES:
        path = ctx.path / name
        if not path.is_file():
            continue
        for number, line in enumerate(
            path.read_text(encoding="utf-8", errors="replace").splitlines(), 1
        ):
            if re.search(r"\bCONNECTOR_TYPE\b", line):
                return _fail(
                    f"CONNECTOR_TYPE is still set in {name}:{number}",
                    "Remove CONNECTOR_TYPE: the SDK sets the type (procedure step 1).",
                )
    return _ok()


# ---------------------------------------------------------------------------
# MS7: the `connector` field of ConnectorSettings
# ---------------------------------------------------------------------------


def _expected_config_base(connector_type: ConnectorType | None) -> str | None:
    if connector_type is None:
        return None
    name = f"Base{connector_type.label.replace(' ', '')}ConnectorConfig"
    return name if name in SDK_CONNECTOR_CONFIG_BASE_NAMES else None


def _connector_config_name(
    ctx: ConnectorContext,
) -> tuple[str | None, CriterionResult | None]:
    """Name of the class typing ``ConnectorSettings.connector``, or a failure."""
    index = class_index(ctx.python_trees)
    # The schema generator accepts either name, ConfigLoader first.
    settings_name = next(
        (n for n in ("ConnectorSettings", "ConfigLoader") if n in index), None
    )
    if settings_name is None:
        return None, _fail(
            "No ConnectorSettings or ConfigLoader class found in src/",
            "Create settings.py with a ConnectorSettings class (procedure step 2).",
        )
    for record in local_mro(settings_name, index):
        statement = find_field(record.node, "connector")
        if isinstance(statement, ast.AnnAssign):
            name = name_of(statement.annotation)
            if name:
                return name, None
    return None, _fail(
        f"{settings_name} does not declare a `connector` field",
        "Declare `connector: <Name>ConnectorConfig = Field(default_factory="
        "<Name>ConnectorConfig)` (procedure step 2).",
    )


def connector_config_class(ctx: ConnectorContext) -> CriterionResult:
    """``ConnectorSettings.connector`` is typed by a subclass of the SDK
    ``Base<Type>ConnectorConfig`` matching the connector type."""
    expected = _expected_config_base(ctx.connector_type)
    if expected is None:
        return _fail(
            "The connector type has no connectors-sdk config base class",
            "Place the connector under one of the connector type directories.",
        )
    name, failure = _connector_config_name(ctx)
    if failure is not None or name is None:
        return failure or _fail("No connector config class", "")
    if not inherits_from(name, expected, class_index(ctx.python_trees)):
        return _fail(
            f"`connector` is typed {name}, which does not inherit {expected}",
            f"Define `class {name}({expected})` in settings.py and type the "
            "`connector` field with it (procedure step 2).",
        )
    return _ok()


# ---------------------------------------------------------------------------
# MS8: connector.id default
# ---------------------------------------------------------------------------


def _declared_id(ctx: ConnectorContext, name: str) -> tuple[ast.expr | None, bool]:
    """The default expression of ``id`` on the config class chain.

    Returns ``(expression, declared)``: ``declared`` is False when no class of the
    chain sets ``id``, and the expression is None when it has no default.
    """
    index = class_index(ctx.python_trees)
    for record in local_mro(name, index):
        statement = find_field(record.node, "id")
        if statement is not None:
            has_default, expression = field_default(statement.value)
            return (expression if has_default else None), True
    return None, False


def _id_literal(ctx: ConnectorContext) -> str | None:
    """The string literal ``connector.id`` defaults to, or None if there is none."""
    name, failure = _connector_config_name(ctx)
    if failure is not None or name is None:
        return None
    expression, _ = _declared_id(ctx, name)
    if isinstance(expression, ast.Constant) and isinstance(expression.value, str):
        return expression.value
    return None


def connector_id(ctx: ConnectorContext) -> CriterionResult:
    """``connector.id`` has a UUIDv4 default.

    The SDK declares the id required with no default, so without the override the
    connector cannot be deployed from the catalog without manual input, and no
    linter catches a missing one. Whether the UUID is shared with another
    connector is MS13.
    """
    name, failure = _connector_config_name(ctx)
    if failure is not None or name is None:
        return failure or _fail("No connector config class", "")
    hint = (
        'Generate one with `python3 -c "import uuid; print(uuid.uuid4())"` and '
        f"set it as the default of `id` in {name} (procedure step 2)."
    )

    expression, declared = _declared_id(ctx, name)
    if not declared:
        return _fail(f"{name} does not set `id`: the SDK field has no default", hint)
    if expression is None:
        return _fail(f"`id` has no default in {name}", hint)
    if not (isinstance(expression, ast.Constant) and isinstance(expression.value, str)):
        return _fail(f"The default of `id` in {name} is not a string literal", hint)
    value = expression.value

    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return _fail(f"The default of `id` ('{value}') is not a valid UUID", hint)
    if parsed.version != 4:
        return _fail(
            f"The default of `id` is a UUID version {parsed.version}, expected 4",
            hint,
        )
    if str(parsed) != value.lower():
        return _fail(f"The default of `id` ('{value}') is not hyphenated", hint)
    return _ok()


# ---------------------------------------------------------------------------
# MS13: the connector id is not shared with another connector
# ---------------------------------------------------------------------------


def connector_id_unique(ctx: ConnectorContext) -> CriterionResult:
    """The UUID ``connector.id`` defaults to appears in no other connector.

    Two connectors with the same id would share one identity in OpenCTI. Every
    ``.py`` file of the repository outside this connector is searched, except
    the ``tests`` directories of other connectors: a test fixture that reuses
    an id as sample data does not give a second connector that identity. The
    connector itself may repeat its id, for instance in its tests, which the
    migration procedure asks for. With no UUID default there is nothing to compare:
    MS8 reports that.
    """
    value = _id_literal(ctx)
    if value is None:
        return _ok()
    try:
        uuid.UUID(value)
    except ValueError:
        return _ok()

    root = find_repo_root(ctx.path)
    if root is None:
        return _fail(
            "Cannot find the repository root (no .git or .jj above the connector) "
            "to check that the id is unique",
            "Run the tool inside the repository checkout.",
        )
    own = ctx.path.resolve()
    others = sorted(
        p
        for p in uuid_locations(root).get(value.lower(), ())
        if not p.is_relative_to(own) and "tests" not in p.relative_to(root).parts
    )
    if others:
        shown = ", ".join(_rel(p.relative_to(root.resolve())) for p in others[:3])
        extra = f" (+{len(others) - 3} more)" if len(others) > 3 else ""
        return _fail(
            f"Connector id {value} is also used by {shown}{extra}",
            "Every connector needs its own UUID: generate one with "
            '`python3 -c "import uuid; print(uuid.uuid4())"` and set it as the '
            "default of `id` (procedure step 2).",
        )
    return _ok()


# ---------------------------------------------------------------------------
# MS14: connector.scope has a list default in the schema
# ---------------------------------------------------------------------------

# The metadata tests (tests/tests_metadata) require a list default for
# CONNECTOR_SCOPE on every type, and a non-empty one except for these two.
_EMPTY_SCOPE_ALLOWED = frozenset({ConnectorType.EXTERNAL_IMPORT, ConnectorType.STREAM})


def connector_scope_default(ctx: ConnectorContext) -> CriterionResult:
    """``connector.scope`` has a list default, so the generated schema has one.

    The SDK declares ``scope`` with no default, so the connector's config class
    must override it with one. This is what
    ``test_connector_config_schema_octi_ui_compatibility_rules`` and the per-type
    schema tests check: a connector that fails them breaks the repository's tests.
    The list must not be empty, except for external-import and stream.

    The criterion blocks only on a proven gap: ``scope`` not overridden on an SDK
    base class, declared without a default, defaulting to ``None`` or to a
    ``default_factory`` (which the JSON schema leaves out), or an empty list where
    that is not allowed. A default it cannot read statically (a constant, a call), a
    settings class it cannot find, or a custom non-SDK base is not judged: other
    criteria report those, and calibration on connectors that already generate a
    valid schema showed such defaults are common.
    """
    name, failure = _connector_config_name(ctx)
    if failure is not None or name is None:
        return _ok()
    hint = (
        f"Set a default on `scope` in {name}, for example `scope: ListFromString = "
        'Field(description="...", default=["<scope>"])` (procedure step 2).'
    )
    index = class_index(ctx.python_trees)
    chain = list(local_mro(name, index))
    for record in chain:
        statement = find_field(record.node, "scope")
        if statement is None:
            continue
        has_default, expression = field_default(statement.value)
        if not has_default:
            return _fail(f"`scope` has no default in {name}", hint)
        if isinstance(expression, ast.Lambda):
            return _fail(
                "`scope` uses a default_factory, which the JSON schema leaves out",
                hint,
            )
        if isinstance(expression, ast.Constant) and expression.value is None:
            return _fail(f"The default of `scope` in {name} is None", hint)
        if (
            isinstance(expression, ast.List)
            and not expression.elts
            and ctx.connector_type not in _EMPTY_SCOPE_ALLOWED
        ):
            return _fail(
                "The default of `scope` is an empty list, which this connector type "
                "does not allow",
                hint,
            )
        return _ok()

    # Never declared on the chain: the field comes from the first non-local base.
    # Judge only when every such base is a connectors-sdk one, whose `scope` has no
    # default.
    external_bases = {
        name_of(base)
        for record in chain
        for base in record.node.bases
        if name_of(base) not in index
    }
    if external_bases and external_bases <= set(SDK_CONNECTOR_CONFIG_BASE_NAMES):
        return _fail(
            f"{name} does not override `scope`: the SDK field has no default", hint
        )
    return _ok()


# ---------------------------------------------------------------------------
# MS9: no legacy configuration loading
# ---------------------------------------------------------------------------

_YAML_LOADERS = frozenset(
    {"load", "safe_load", "full_load", "unsafe_load", "load_all", "safe_load_all"}
)


def _yaml_aliases(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Names bound to the yaml module, and to its loader functions."""
    modules: set[str] = set()
    functions: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update((a.asname or a.name) for a in node.names if a.name == "yaml")
        elif isinstance(node, ast.ImportFrom) and node.module == "yaml":
            functions.update(
                (a.asname or a.name) for a in node.names if a.name in _YAML_LOADERS
            )
    return modules, functions


def legacy_config_removed(ctx: ConnectorContext) -> CriterionResult:
    """No ``get_config_variable``, and no yaml loading of ``config.yml``.

    A file that cannot be parsed fails the criterion: it could hide either.
    Mentions in comments and strings are ignored. Loading some other yaml file is
    allowed: only a loader call in a file that names ``config.yml`` or
    ``config.yaml`` counts.
    """
    unparsable = sorted(set(ctx.python_sources) - set(ctx.python_trees))
    if unparsable:
        return _fail(
            f"Cannot parse {_rel(unparsable[0])}, so legacy config calls "
            "cannot be ruled out",
            "Fix the syntax error.",
        )
    for path in sorted(ctx.python_trees):
        tree = ctx.python_trees[path]
        for node in ast.walk(tree):
            used = (
                (isinstance(node, ast.Name) and node.id == "get_config_variable")
                or (
                    isinstance(node, ast.Attribute)
                    and node.attr == "get_config_variable"
                )
                or (isinstance(node, ast.alias) and node.name == "get_config_variable")
            )
            if used:
                line = getattr(node, "lineno", None)
                where = f"{_rel(path)}:{line}" if line else _rel(path)
                return _fail(
                    f"get_config_variable is still used in {where}",
                    "Read the value from `self.config.<section>.<key>` "
                    "(procedure step 3).",
                )
        text = ctx.python_sources[path]
        if "config.yml" not in text and "config.yaml" not in text:
            continue
        modules, functions = _yaml_aliases(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            loads = (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in modules
                and func.attr in _YAML_LOADERS
            ) or (isinstance(func, ast.Name) and func.id in functions)
            if loads:
                return _fail(
                    f"{_rel(path)}:{node.lineno} loads config.yml with yaml",
                    "Remove the yaml loading: ConnectorSettings reads config.yml "
                    "(procedure step 3).",
                )
    return _ok()


# ---------------------------------------------------------------------------
# MS10: helper built from the settings
# ---------------------------------------------------------------------------


def _is_to_helper_config(node: ast.expr | None) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "to_helper_config"
    )


def helper_from_settings(ctx: ConnectorContext) -> CriterionResult:
    """Every ``OpenCTIConnectorHelper`` is built with ``config=...to_helper_config()``.

    The value may be a variable or attribute assigned from ``to_helper_config()``
    in the same file. At least one helper must be built in ``src/``.
    """
    hint = (
        "Build it as `OpenCTIConnectorHelper(config=self.config.to_helper_config())` "
        "(procedure step 3)."
    )
    found = False
    for path in sorted(ctx.python_trees):
        tree = ctx.python_trees[path]
        derived = {
            name_of(target)
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign) and _is_to_helper_config(node.value)
            for target in node.targets
        }
        for node in ast.walk(tree):
            if not (
                isinstance(node, ast.Call)
                and name_of(node.func) == "OpenCTIConnectorHelper"
            ):
                continue
            found = True
            value = next((k.value for k in node.keywords if k.arg == "config"), None)
            if _is_to_helper_config(value) or (
                isinstance(value, (ast.Name, ast.Attribute))
                and name_of(value) in derived
            ):
                continue
            return _fail(
                f"OpenCTIConnectorHelper at {_rel(path)}:{node.lineno} is not built "
                "with config=...to_helper_config()",
                hint,
            )
    if not found:
        return _fail("No OpenCTIConnectorHelper(...) call found in src/", hint)
    return _ok()


# ---------------------------------------------------------------------------
# MS11: ConnectorSettings importable by the schema generator
# ---------------------------------------------------------------------------

_GENERATOR_MODULES = (Path("src/__init__.py"), Path("src/main.py"))


def settings_exported(ctx: ConnectorContext) -> CriterionResult:
    """``ConnectorSettings`` or ``ConfigLoader`` is exported by ``src/__init__.py``
    or ``src/main.py``.

    That is what the schema generator imports: ``from src import ...`` then
    ``from src.main import ...``, trying ``ConfigLoader`` before
    ``ConnectorSettings``. Either name generates a schema. The stricter form
    refuses a legacy ``ConfigLoader``, which the generator would pick over a
    ``ConnectorSettings`` and so build the schema from the old config.
    """
    for path in _GENERATOR_MODULES:
        if path in ctx.python_trees:
            exported = exported_names(ctx.python_trees[path])
            if exported & {"ConnectorSettings", "ConfigLoader"}:
                return _ok()
    return _fail(
        "Neither src/__init__.py nor src/main.py exports ConnectorSettings "
        "or ConfigLoader",
        "Add src/__init__.py with `from <pkg>.settings import ConnectorSettings` "
        'and `__all__ = ["ConnectorSettings"]` (procedure step 2).',
    )


# ---------------------------------------------------------------------------
# MS12: tests
# ---------------------------------------------------------------------------


def _function_names(path: Path) -> set[str] | None:
    """Names of every function defined in a test file, or None if unparsable."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, ValueError):
        return None
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def tests_present(ctx: ConnectorContext) -> CriterionResult:
    """The test scaffolding and the named settings and wiring tests exist.

    Procedure step 4: ``tests/test-requirements.txt``, ``tests/conftest.py``,
    the four tests of ``tests/tests_connector/test_settings.py`` and the three
    of ``tests/test_main.py``. They are written before the flag is set, because
    the flag is set last.
    """
    problems: list[str] = []
    for name in ("tests/test-requirements.txt", "tests/conftest.py"):
        if not (ctx.path / name).is_file():
            problems.append(f"{name} is missing")
    for path, expected in (
        (SETTINGS_TESTS, SETTINGS_TEST_NAMES),
        (MAIN_TESTS, MAIN_TEST_NAMES),
    ):
        file = ctx.path / path
        if not file.is_file():
            problems.append(f"{_rel(path)} is missing")
            continue
        found = _function_names(file)
        if found is None:
            problems.append(f"{_rel(path)} cannot be parsed")
            continue
        missing = [n for n in expected if n not in found]
        if missing:
            problems.append(f"{_rel(path)} lacks {', '.join(missing)}")
    if problems:
        return _fail(
            "; ".join(problems),
            "Add the tests described in procedure step 4 (follow templates/<type>/tests/).",
        )
    return _ok()


# ---------------------------------------------------------------------------
# Criteria in the order they are reported
# ---------------------------------------------------------------------------

# Advisory criteria (blocking=False) are reported but do not stop the flag.
CRITERIA = (
    Criterion("MS1", "manifest has a boolean flag", manifest_flag),
    Criterion("MS2", "SDK settings (VC305)", linter_sdk_settings, blocking=False),
    Criterion("MS3", "settings tests (VC325)", linter_settings_tests, blocking=False),
    Criterion("MS4", "config samples (VC104)", linter_config_samples, blocking=False),
    Criterion("MS5", "dependencies", dependencies, schema_generation=True),
    Criterion("MS6", "normalized config files", config_files, blocking=False),
    Criterion("MS7", "connector config class", connector_config_class, blocking=False),
    Criterion("MS8", "unique UUIDv4 connector id", connector_id, blocking=False),
    Criterion("MS9", "no legacy config loading", legacy_config_removed, blocking=False),
    Criterion(
        "MS10", "helper built from settings", helper_from_settings, blocking=False
    ),
    Criterion(
        "MS11", "ConnectorSettings exported", settings_exported, schema_generation=True
    ),
    Criterion("MS12", "tests present", tests_present, blocking=False),
    Criterion("MS13", "connector id not shared", connector_id_unique),
    Criterion(
        "MS14", "connector scope has a default", connector_scope_default, blocking=False
    ),
)
