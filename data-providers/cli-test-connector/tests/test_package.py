"""The package imports from its installed project."""

from importlib import import_module


def test_package_imports() -> None:
    assert import_module("cli_test_connector").__name__ == "cli_test_connector"
