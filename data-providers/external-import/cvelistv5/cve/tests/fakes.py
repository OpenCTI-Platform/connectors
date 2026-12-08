"""Fake GitPython repository returning canned command outputs."""

import json
from pathlib import Path
from typing import Any

from git.exc import GitCommandError

SHA = "0db42540ff1da71de67d5acbc2952ca4e4bce0c2"


def git_error(status: int = 128, stderr: str = "fatal: boom") -> GitCommandError:
    """The error GitPython raises on a failed command."""
    return GitCommandError(["git"], status, stderr.encode())


def record(cve_id: str = "CVE-2024-12345", **metadata: Any) -> dict[str, Any]:
    return {
        "dataType": "CVE_RECORD",
        "dataVersion": "5.1",
        "cveMetadata": {
            "cveId": cve_id,
            "state": "PUBLISHED",
            "dateUpdated": "2026-12-01T10:00:00.000Z",
            **metadata,
        },
        "containers": {"cna": {"descriptions": [{"lang": "en", "value": "A flaw."}]}},
    }


def record_text(payload: Any) -> str:
    return json.dumps(payload)


class FakeGit:
    """The ``repo.git`` command proxy. Each command returns its canned outputs
    in order (an exception is raised), and the calls are recorded."""

    def __init__(
        self,
        shallow: list[Any] | None = None,
        fetches: list[Any] | None = None,
        rev_lists: list[Any] | None = None,
        diffs: list[Any] | None = None,
        shows: dict[str, Any] | None = None,
    ) -> None:
        self.outputs: dict[str, list[Any]] = {
            "rev_parse": list(shallow or ["true"]),
            "fetch": list(fetches or [""]),
            "rev_list": list(rev_lists or [SHA]),
            "diff": list(diffs or [""]),
        }
        self.shows = shows or {}
        self.calls: list[tuple[str, tuple[str, ...]]] = []

    def _answer(self, command: str, args: tuple[str, ...]) -> Any:
        self.calls.append((command, args))
        outputs = self.outputs[command]
        output = outputs.pop(0) if len(outputs) > 1 else outputs[0]
        if isinstance(output, BaseException):
            raise output
        return output

    def rev_parse(self, *args: str) -> Any:
        return self._answer("rev_parse", args)

    def fetch(self, *args: str) -> Any:
        return self._answer("fetch", args)

    def rev_list(self, *args: str) -> Any:
        return self._answer("rev_list", args)

    def diff(self, *args: str) -> Any:
        return self._answer("diff", args)

    def show(self, *args: str) -> Any:
        self.calls.append(("show", args))
        output = self.shows.get(args[0], git_error(128, f"fatal: path '{args[0]}' does not exist"))
        if isinstance(output, BaseException):
            raise output
        return output

    def args_of(self, command: str) -> list[tuple[str, ...]]:
        return [args for name, args in self.calls if name == command]


class FakeRepo:
    """Stands for ``git.Repo``: the class (open, clone) and an instance."""

    clones: list[tuple[str, Path, dict[str, Any]]] = []
    opened: list[Path] = []

    def __init__(self, path: Path | None = None, git: FakeGit | None = None) -> None:
        if path is not None:
            FakeRepo.opened.append(path)
        self.git = git or FakeGit()

    @classmethod
    def clone_from(cls, url: str, to_path: Path, **kwargs: Any) -> "FakeRepo":
        cls.clones.append((url, to_path, kwargs))
        return cls()
