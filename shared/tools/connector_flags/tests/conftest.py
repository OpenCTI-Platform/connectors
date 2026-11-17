"""Shared fixtures for connector-flags tests."""

from collections.abc import Callable
from pathlib import Path

import pytest
from connector_flags.models import Criterion, CriterionResult
from connector_flags.registry import FlagDefinition, FlagRegistry
from connector_flags.runner import discover_flags
from connector_linter.models import ConnectorContext
from support import MANIFEST_RELATIVE_PATH


@pytest.fixture()
def _clean_registry():
    """Save and restore the global flag registry around each test."""
    discover_flags()
    saved = dict(FlagRegistry._flags)
    yield
    FlagRegistry._flags.clear()
    FlagRegistry._flags.update(saved)


@pytest.fixture()
def make_connector(tmp_path: Path) -> Callable[..., Path]:
    """Factory: build a connector directory holding a manifest written verbatim.

    ``manifest`` is the exact content of the file (str or bytes), so tests control
    the trailing newline, the indentation and the key order. ``None`` writes no
    manifest at all.
    """

    def _make(
        manifest: str | bytes | None,
        *,
        type_dir: str = "external-import",
        name: str = "test-connector",
    ) -> Path:
        connector = tmp_path / type_dir / name
        (connector / "src").mkdir(parents=True)
        if manifest is not None:
            path = connector / MANIFEST_RELATIVE_PATH
            path.parent.mkdir(parents=True)
            data = manifest.encode() if isinstance(manifest, str) else manifest
            path.write_bytes(data)
        return connector

    return _make


@pytest.fixture()
def fake_flag(_clean_registry):
    """Register ``fake_flag``: one criterion that passes unless a marker file exists.

    The criterion fails when ``<connector>/BLOCK`` exists. ``post_activate`` is
    driven by ``FakeFlag.post_result`` (a bool or an exception to raise) and records its calls.
    """

    def _marker_absent(ctx: ConnectorContext) -> CriterionResult:
        if (ctx.path / "BLOCK").exists():
            return CriterionResult(False, "BLOCK file present", "remove the BLOCK file")
        return CriterionResult(True)

    @FlagRegistry.register
    class FakeFlag(FlagDefinition):
        key = "fake_flag"
        description = "A flag registered by the tests."
        criteria = (Criterion("F1", "marker absent", _marker_absent),)
        post_result: bool | BaseException = True
        calls: list[Path] = []

        def post_activate(self, ctx: ConnectorContext) -> bool:
            type(self).calls.append(ctx.path)
            if isinstance(type(self).post_result, BaseException):
                raise type(self).post_result
            return type(self).post_result

    FakeFlag.calls = []
    FakeFlag.post_result = True
    return FakeFlag


@pytest.fixture()
def advisory_flag(_clean_registry):
    """A flag with one blocking and one advisory criterion, both controllable."""

    def _blocking(ctx):
        ok = not (ctx.path / "BLOCK").exists()
        return CriterionResult(ok, "" if ok else "BLOCK present", "remove BLOCK")

    def _advisory(ctx):
        ok = not (ctx.path / "NOTE").exists()
        return CriterionResult(ok, "" if ok else "NOTE present", "remove NOTE")

    @FlagRegistry.register
    class AdvisoryFlag(FlagDefinition):
        key = "advisory_flag"
        description = "d"
        criteria = (
            Criterion("A1", "blocking one", _blocking),
            Criterion("A2", "advisory one", _advisory, blocking=False),
        )

    return AdvisoryFlag


@pytest.fixture()
def schema_flag(_clean_registry):
    """Two blocking criteria: S1 matters for schema generation, X1 does not.

    The criteria fail when the marker file ``S`` or ``X`` exists.
    """

    def _marker(name):
        def _check(ctx):
            ok = not (ctx.path / name).exists()
            return CriterionResult(ok, "" if ok else f"{name} present", "remove it")

        return _check

    @FlagRegistry.register
    class SchemaFlag(FlagDefinition):
        key = "schema_flag"
        description = "d"
        criteria = (
            Criterion("S1", "schema one", _marker("S"), schema_generation=True),
            Criterion("X1", "other one", _marker("X")),
        )

    return SchemaFlag
