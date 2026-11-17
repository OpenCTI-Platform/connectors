"""Tests for the flag registry and its automatic discovery."""

import sys
import textwrap

import pytest
from connector_flags.models import Criterion, CriterionResult
from connector_flags.registry import FlagDefinition, FlagRegistry
from connector_flags.runner import discover_flags


def _ok(ctx) -> CriterionResult:
    return CriterionResult(True)


def test_register_exposes_a_flag_instance_by_key(fake_flag):
    flag = FlagRegistry.get("fake_flag")

    assert isinstance(flag, fake_flag)
    assert "fake_flag" in FlagRegistry.get_all()


def test_get_all_is_sorted_by_key(_clean_registry):
    for key in ("zz_flag", "aa_flag"):
        FlagRegistry.register(
            type(
                key,
                (FlagDefinition,),
                {
                    "key": key,
                    "description": "d",
                    "criteria": (Criterion("C1", "n", _ok),),
                },
            )
        )

    keys = list(FlagRegistry.get_all())

    assert keys == sorted(keys)


def test_get_unknown_key_raises(_clean_registry):
    with pytest.raises(KeyError, match="nope"):
        FlagRegistry.get("nope")


def test_duplicate_key_from_another_class_is_rejected(fake_flag):
    class Other(FlagDefinition):
        key = "fake_flag"
        description = "d"
        criteria = (Criterion("C1", "n", _ok),)

    with pytest.raises(ValueError, match="already registered"):
        FlagRegistry.register(Other)


def test_duplicate_criterion_ids_are_rejected(_clean_registry):
    class Dup(FlagDefinition):
        key = "dup_flag"
        description = "d"
        criteria = (Criterion("C1", "a", _ok), Criterion("C1", "b", _ok))

    with pytest.raises(ValueError, match="duplicate criterion id"):
        FlagRegistry.register(Dup)


def test_flag_without_criteria_is_rejected(_clean_registry):
    class Empty(FlagDefinition):
        key = "empty_flag"
        description = "d"
        criteria = ()

    with pytest.raises(ValueError, match="at least one criterion"):
        FlagRegistry.register(Empty)


def test_flag_without_key_is_rejected(_clean_registry):
    class Keyless(FlagDefinition):
        description = "d"
        criteria = (Criterion("C1", "n", _ok),)

    with pytest.raises(ValueError, match="key"):
        FlagRegistry.register(Keyless)


def test_has_post_activate_reflects_the_override(fake_flag, _clean_registry):
    class Plain(FlagDefinition):
        key = "plain_flag"
        description = "d"
        criteria = (Criterion("C1", "n", _ok),)

    FlagRegistry.register(Plain)

    assert FlagRegistry.get("fake_flag").has_post_activate is True
    assert FlagRegistry.get("plain_flag").has_post_activate is False


def test_modules_dropped_in_a_flags_package_are_discovered(
    tmp_path, monkeypatch, _clean_registry
):
    # Adding a flag is adding a module: no registry, CLI or runner edit.
    package = tmp_path / "fake_flags_pkg"
    (package / "sub_flag").mkdir(parents=True)
    (package / "__init__.py").write_text('"""Fake flags."""\n')
    (package / "_private.py").write_text("raise RuntimeError('must be skipped')\n")
    (package / "plain.py").write_text(_flag_module("plain_discovered"))
    (package / "sub_flag" / "__init__.py").write_text(_flag_module("pkg_discovered"))
    monkeypatch.syspath_prepend(str(tmp_path))
    for name in [m for m in sys.modules if m.startswith("fake_flags_pkg")]:
        monkeypatch.delitem(sys.modules, name)

    import fake_flags_pkg

    discover_flags(fake_flags_pkg)

    assert {"plain_discovered", "pkg_discovered"} <= set(FlagRegistry.get_all())


def test_real_flags_package_is_discovered_once(_clean_registry):
    discover_flags()
    first = dict(FlagRegistry.get_all())

    discover_flags()

    assert dict(FlagRegistry.get_all()) == first


def _flag_module(key: str) -> str:
    return textwrap.dedent(f"""
        from connector_flags.models import Criterion, CriterionResult
        from connector_flags.registry import FlagDefinition, FlagRegistry


        def _ok(ctx):
            return CriterionResult(True)


        @FlagRegistry.register
        class _Flag(FlagDefinition):
            key = "{key}"
            description = "discovered"
            criteria = (Criterion("C1", "ok", _ok),)
        """)
