"""Static-analysis helpers shared by the manager_supported criteria."""

import ast
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

# Directories never worth scanning: virtualenvs, caches, VCS metadata.
SKIPPED_DIRS = frozenset(
    {
        ".git",
        ".jj",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "site-packages",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
    }
)

# A jj workspace may have no .git directory, so both mark a repository root.
REPO_MARKERS = (".git", ".jj")

_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE
)


def find_repo_root(start: Path) -> Path | None:
    """Walk up from ``start`` to the directory holding ``.git`` or ``.jj``."""
    for candidate in (start, *start.parents):
        if any((candidate / marker).exists() for marker in REPO_MARKERS):
            return candidate
    return None


# ---------------------------------------------------------------------------
# UUID index of the repository's Python files
# ---------------------------------------------------------------------------

_UUID_INDEX: dict[Path, dict[str, set[Path]]] = {}


def _python_files(root: Path) -> Iterator[Path]:
    for directory, subdirs, files in os.walk(root):
        subdirs[:] = [d for d in subdirs if d not in SKIPPED_DIRS]
        for name in files:
            if name.endswith(".py"):
                yield Path(directory) / name


def uuid_locations(root: Path) -> dict[str, set[Path]]:
    """Map each lower-cased UUID found in a ``.py`` file under ``root`` to files.

    The repository holds thousands of Python files and the criterion runs once
    per connector, so the index is built once per root and reused for the life
    of the process.
    """
    root = root.resolve()
    if root not in _UUID_INDEX:
        index: dict[str, set[Path]] = {}
        for path in _python_files(root):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for match in _UUID_RE.findall(text):
                index.setdefault(match.lower(), set()).add(path.resolve())
        _UUID_INDEX[root] = index
    return _UUID_INDEX[root]


# ---------------------------------------------------------------------------
# Classes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ClassRecord:
    path: Path  # relative to the connector root
    node: ast.ClassDef


def name_of(node: ast.expr | None) -> str | None:
    """The last name of ``X``, ``a.X`` or the string annotation ``"X"``."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.strip() or None
    return None


def class_index(trees: dict[Path, ast.Module]) -> dict[str, ClassRecord]:
    """Classes defined in ``src/`` by name. The first one (by path) wins."""
    index: dict[str, ClassRecord] = {}
    for path in sorted(trees):
        for node in ast.walk(trees[path]):
            if isinstance(node, ast.ClassDef) and node.name not in index:
                index[node.name] = ClassRecord(path, node)
    return index


def local_mro(name: str, index: dict[str, ClassRecord]) -> Iterator[ClassRecord]:
    """``name`` then its ancestors defined in ``src/``, nearest first."""
    seen: set[str] = set()
    queue = [name]
    while queue:
        current = queue.pop(0)
        record = index.get(current)
        if record is None or current in seen:
            continue
        seen.add(current)
        yield record
        queue.extend(b for b in map(name_of, record.node.bases) if b)


def inherits_from(name: str, target: str, index: dict[str, ClassRecord]) -> bool:
    """True when ``name`` has ``target`` among its bases, directly or through
    classes defined in ``src/``."""
    return any(
        name_of(base) == target
        for record in local_mro(name, index)
        for base in record.node.bases
    )


def find_field(cls: ast.ClassDef, field: str) -> ast.AnnAssign | ast.Assign | None:
    """The statement that declares ``field`` in the class body, if any."""
    for statement in cls.body:
        if isinstance(statement, ast.AnnAssign) and name_of(statement.target) == field:
            return statement
        if isinstance(statement, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == field for t in statement.targets
        ):
            return statement
    return None


def field_default(value: ast.expr | None) -> tuple[bool, ast.expr | None]:
    """Unwrap ``Field(default=...)`` to the default expression.

    Returns ``(has_default, expression)``. ``Field(default_factory=...)`` has a
    default but it is not a literal, so it is returned as the factory call.
    """
    if value is None:
        return False, None
    if isinstance(value, ast.Call) and name_of(value.func) == "Field":
        for keyword in value.keywords:
            if keyword.arg == "default":
                return True, keyword.value
            if keyword.arg == "default_factory":
                return True, keyword.value
        if value.args and not (
            isinstance(value.args[0], ast.Constant) and value.args[0].value is ...
        ):
            return True, value.args[0]
        return False, None
    return True, value


def exported_names(tree: ast.Module) -> set[str]:
    """Names a module binds at top level through import, class or assignment."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update((a.asname or a.name).split(".")[0] for a in node.names)
        elif isinstance(node, ast.ClassDef):
            names.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names.update(t.id for t in targets if isinstance(t, ast.Name))
    return names
