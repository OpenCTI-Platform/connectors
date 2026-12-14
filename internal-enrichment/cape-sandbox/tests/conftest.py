"""Pytest fixtures shared by all the tests."""

import importlib.util
from pathlib import Path

import pytest

SRC_FILE = Path(__file__).resolve().parent.parent / "src" / "cape-sandbox.py"


@pytest.fixture(scope="session")
def cape_module():
    """The connector module, loaded from its file (its name has a hyphen)."""
    spec = importlib.util.spec_from_file_location("cape_sandbox", SRC_FILE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
