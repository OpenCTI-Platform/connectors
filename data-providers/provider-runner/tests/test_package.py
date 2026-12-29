"""The package imports, and depends on the shared contract but on no provider."""

import ast
import sys
import tomllib
from importlib import import_module
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
ALLOWED_IMPORTS = {"provider_runner", "shared", "pydantic", "pydantic_settings", "stix2"}


def test_package_imports() -> None:
    assert import_module("provider_runner").__name__ == "provider_runner"


def test_only_declared_dependency_is_shared() -> None:
    project = tomllib.loads((PROJECT / "pyproject.toml").read_text(encoding="utf-8"))

    assert project["project"]["dependencies"] == ["data-providers-shared"]


def test_imports_no_provider() -> None:
    imported: set[str] = set()
    for source in (PROJECT / "provider_runner").glob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])

    assert imported - sys.stdlib_module_names - ALLOWED_IMPORTS == set()
