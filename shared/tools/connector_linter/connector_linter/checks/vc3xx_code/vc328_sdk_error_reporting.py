"""VC328 — External-import connectors must report their run errors to OpenCTI.

An external-import connector gives a callback to ``helper.schedule_process``
(or ``schedule_iso``). pycti sends to OpenCTI an error that escapes this
callback. Two ways are accepted:

- wrap the callback with ``report_connector_errors`` from connectors-sdk (as a
  decorator or as a function, under its own name, an alias, or as
  ``connectors_sdk.report_connector_errors``): it also records the
  ``ConnectorError`` created and handled during the run
  (``ProviderApi*Error``, ``DataConversionError``, ...) and raises them at the
  end of the run;
- let the error escape the callback, which the check finds as the callback
  given to ``schedule_process`` or ``schedule_iso`` and defined in the same file.

This check reports:

- a callback that is neither wrapped by ``report_connector_errors`` nor found
  as the callback given to ``schedule_process`` or ``schedule_iso`` in a file
  it is defined in;
- a top-level ``except`` in such a callback that catches
  ``Exception``, ``BaseException`` (alone or in a tuple) or everything, and does
  not re-raise: the error is swallowed and never reported. The handlers of a
  ``try`` nested in a loop or in another ``try`` are not top-level: they may
  skip an item. A handler that only raises under a condition still swallows;
- any use of ``ErrorStore``: a connector only raises or handles errors, the SDK
  owns the recording.

A callback is only inspected for swallowed errors when it is defined in the file
that wraps it or schedules it.

Reference implementations: teamt5, accenture-acti, recorded-future-risk-lists.
``connectors_sdk.ExternalImportConnector`` does not report the errors by itself
yet: subclass it and decorate ``callback`` (see recorded-future-risk-lists).
s3 lets the error that stops the run escape its callback instead.

Scope: External-import connectors.
"""

import ast
from pathlib import Path

from connector_linter.models import (
    CheckFinding,
    ConnectorContext,
    ConnectorType,
    Severity,
    no_python_sources_finding,
)
from connector_linter.registry import CheckRegistry

# ---------------------------------------------------------------------------
# Names of the SDK mechanism. ``report_connector_errors`` wraps the callback;
# ``ErrorStore`` is the SDK's own singleton, off limits for connector code.
# ---------------------------------------------------------------------------
_DECORATOR = "report_connector_errors"
_ERROR_STORE = "ErrorStore"
_SDK_MODULE = "connectors_sdk"

# ---------------------------------------------------------------------------
# pycti helper methods that run the callback of an external-import connector.
# ---------------------------------------------------------------------------
_SCHEDULERS = frozenset({"schedule_process", "schedule_iso"})

# ---------------------------------------------------------------------------
# Exception classes that catch every error of a run: a top-level handler for
# one of them must re-raise, otherwise the run's errors are swallowed.
# ---------------------------------------------------------------------------
_CATCH_ALL = frozenset({"Exception", "BaseException"})

_FunctionDef = ast.FunctionDef | ast.AsyncFunctionDef


def _is_sdk_module(name: str) -> bool:
    """Tell whether ``name`` is ``connectors_sdk`` or one of its submodules."""
    return name == _SDK_MODULE or name.startswith(f"{_SDK_MODULE}.")


def _sdk_aliases(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Return the local names bound to the decorator and to connectors-sdk.

    ``from connectors_sdk import report_connector_errors as rce`` binds ``rce``
    to the decorator, ``import connectors_sdk as sdk`` binds ``sdk`` to the SDK.
    """
    decorator_names: set[str] = set()
    module_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            if _is_sdk_module(node.module):
                decorator_names.update(
                    a.asname or a.name for a in node.names if a.name == _DECORATOR
                )
        elif isinstance(node, ast.Import):
            module_names.update(
                a.asname or a.name for a in node.names if _is_sdk_module(a.name)
            )
    return decorator_names, module_names


def _is_decorator_ref(
    node: ast.expr, decorator_names: set[str], module_names: set[str]
) -> bool:
    """Tell whether ``node`` (or its call) names ``report_connector_errors``."""
    if isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Name):
        return node.id in decorator_names
    if isinstance(node, ast.Attribute) and node.attr == _DECORATOR:
        root = node.value
        while isinstance(root, ast.Attribute):
            root = root.value
        return isinstance(root, ast.Name) and root.id in module_names
    return False


def _name_of(node: ast.expr) -> str | None:
    """Return the name of ``name`` or ``obj.name``, else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _reporting_callbacks(tree: ast.Module) -> tuple[bool, list[_FunctionDef]]:
    """Return whether the tree has a reporting callback, and the ones it defines.

    A callback is wrapped by ``report_connector_errors`` (decorator form, or
    ``report_connector_errors(self.callback)``), or given to ``schedule_process``
    or ``schedule_iso``. The wrapping call counts even when the callback is
    defined in another file; a callback given to the scheduler only counts when
    a function of that name is defined here. Functions are returned when defined here.
    """
    decorator_names, module_names = _sdk_aliases(tree)
    functions = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    wrapped = [
        fn
        for fn in functions
        if any(
            _is_decorator_ref(dec, decorator_names, module_names)
            for dec in fn.decorator_list
        )
    ]
    wrapped_names = set()
    has_call_form = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _is_decorator_ref(
            node.func, decorator_names, module_names
        ):
            has_call_form = True
            wrapped_names.update(_name_of(arg) for arg in node.args[:1])
        elif isinstance(node, ast.Call) and _name_of(node.func) in _SCHEDULERS:
            callback = next(
                (kw.value for kw in node.keywords if kw.arg == "message_callback"),
                node.args[0] if node.args else None,
            )
            if callback is not None and _name_of(callback) is not None:
                wrapped_names.add(_name_of(callback))
    wrapped.extend(
        fn for fn in functions if fn.name in wrapped_names and fn not in wrapped
    )
    return bool(wrapped) or has_call_form, wrapped


def _top_level_tries(body: list[ast.stmt]) -> list[ast.Try]:
    """Return the ``try`` statements of a function that are not per-item.

    Goes through ``with`` and ``if`` blocks, but not through loops, nested
    ``try`` or nested definitions: their handlers may skip an item.
    """
    tries: list[ast.Try] = []
    for stmt in body:
        if isinstance(stmt, ast.Try):
            tries.append(stmt)
        elif isinstance(stmt, ast.With | ast.AsyncWith):
            tries.extend(_top_level_tries(stmt.body))
        elif isinstance(stmt, ast.If):
            tries.extend(_top_level_tries(stmt.body))
            tries.extend(_top_level_tries(stmt.orelse))
    return tries


def _is_catch_all(handler: ast.ExceptHandler) -> bool:
    """Tell whether ``handler`` catches every error (bare, or Exception in a tuple)."""
    caught = handler.type
    if caught is None:
        return True
    names = caught.elts if isinstance(caught, ast.Tuple) else [caught]
    return any(_name_of(n) in _CATCH_ALL for n in names)


def _swallowing_handlers(fn: _FunctionDef) -> list[ast.ExceptHandler]:
    """Return the top-level catch-all handlers of ``fn`` that never re-raise.

    Only a ``raise`` that always runs counts: a direct statement of the handler.
    """
    return [
        handler
        for stmt in _top_level_tries(fn.body)
        for handler in stmt.handlers
        if _is_catch_all(handler)
        and not any(isinstance(s, ast.Raise) for s in handler.body)
    ]


def _error_store_uses(trees: dict[Path, ast.Module]) -> list[tuple[Path, int]]:
    """Return (file, line) of every import or use of ``ErrorStore``."""
    return sorted(
        (file_path, node.lineno)
        for file_path, tree in trees.items()
        for node in ast.walk(tree)
        if (isinstance(node, ast.Name) and node.id == _ERROR_STORE)
        or (
            isinstance(node, ast.ImportFrom)
            and any(a.name == _ERROR_STORE for a in node.names)
        )
    )


@CheckRegistry.register(
    code="VC328",
    name="sdk-error-reporting",
    description="External-import run callback must report its errors (report_connector_errors, or errors escaping the callback)",
    severity=Severity.ERROR,
    applicable_types={ConnectorType.EXTERNAL_IMPORT},
)
def check_sdk_error_reporting(ctx: ConnectorContext) -> list[CheckFinding]:
    """Check that the run callback reports its errors to OpenCTI.

    The callback is wrapped by ``report_connector_errors`` or given to
    ``schedule_process``/``schedule_iso``. It must not swallow errors in a
    top-level catch-all ``except``, and the connector must not use ``ErrorStore``.
    """
    if not ctx.python_sources:
        return [no_python_sources_finding()]

    trees = ctx.python_trees
    findings: list[CheckFinding] = []

    any_wrapped = False
    wrapped_functions: list[tuple[Path, _FunctionDef]] = []
    for file_path, tree in trees.items():
        wraps, functions = _reporting_callbacks(tree)
        any_wrapped = any_wrapped or wraps
        wrapped_functions.extend((file_path, fn) for fn in functions)

    if not any_wrapped:
        findings.append(
            CheckFinding(
                message=(
                    "Run callback is not wrapped by report_connector_errors and no "
                    "callback given to schedule_process is defined in the connector"
                ),
                severity=Severity.ERROR,
                suggestion=(
                    "Import report_connector_errors from connectors_sdk and decorate the "
                    "callback given to helper.schedule_process with it (subclass "
                    "ExternalImportConnector and decorate callback() when the SDK base "
                    "class runs the loop), or define that callback in the connector so "
                    "that its errors escape it. See connectors-sdk/docs/"
                    "HOW_TO_Handle_errors_in_connectors.md"
                ),
            )
        )

    for file_path, fn in wrapped_functions:
        findings.extend(
            CheckFinding(
                message=(
                    f"{fn.name}() swallows the error in a top-level except: "
                    "it is never reported to OpenCTI"
                ),
                severity=Severity.ERROR,
                file_path=file_path,
                line=handler.lineno,
                suggestion=(
                    "Log the error, then re-raise it with a bare `raise`: "
                    "report_connector_errors records it and raises it to pycti"
                ),
            )
            for handler in _swallowing_handlers(fn)
        )

    findings.extend(
        CheckFinding(
            message="ErrorStore used in connector code",
            severity=Severity.ERROR,
            file_path=file_path,
            line=line,
            suggestion=(
                "Remove it: a ConnectorError records itself when created, and "
                "report_connector_errors starts and stops the recording"
            ),
        )
        for file_path, line in _error_store_uses(trees)
    )

    return findings or [
        CheckFinding(
            message="Run errors reported to OpenCTI ✓",
            severity=Severity.INFO,
        )
    ]
