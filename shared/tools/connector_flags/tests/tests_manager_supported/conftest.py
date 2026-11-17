"""Fixtures for the manager_supported tests."""

from collections.abc import Callable
from pathlib import Path

import pytest
from connector_linter.models import ConnectorContext
from ms_support import Repo


@pytest.fixture()
def repo(tmp_path: Path) -> Repo:
    (tmp_path / ".git").mkdir()
    return Repo(tmp_path)


@pytest.fixture()
def connector(repo: Repo) -> Callable[..., ConnectorContext]:
    """Factory: build the good connector with ``overrides`` and load its context."""

    def _make(overrides: dict[str, str | None] | None = None) -> ConnectorContext:
        repo.build(overrides)
        return repo.ctx()

    return _make
