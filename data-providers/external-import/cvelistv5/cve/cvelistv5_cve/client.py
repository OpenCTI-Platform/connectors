"""Thin wrapper over GitPython, for the CVE records of cvelistV5.

The source is a git repository, read through a local clone. The clone is
partial and shallow: no blob is downloaded until a record is read
(``--filter=blob:none``), no file is checked out (``--no-checkout``), and the
history is fetched back to the date a poll needs (``--shallow-since``). A
record is read with ``git show <ref>:<path>``, which downloads its blob on
demand.

Each method turns the output of a git command into plain data, or raises
Cvelistv5APIError. GitPython raises ``GitCommandError`` (exit status, stderr)
on a failed command: the "status code" of the error is the git exit status.
"""

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from git import Repo
from git.exc import GitCommandError, InvalidGitRepositoryError, NoSuchPathError

CVES_DIRECTORY = "cves"
REMOTE = "origin"
# Tree of a repository with no file: diffing against it lists every file.
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
CVE_ID = re.compile(r"^CVE-(\d{4})-(\d{4,})$")
RECORD_PATH = re.compile(rf"^{CVES_DIRECTORY}/(\d{{4}})/\d+xxx/(CVE-\d{{4}}-\d{{4,}})\.json$")
COMMIT_SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


class Cvelistv5APIError(Exception):
    """A git command failed, or its output is not what was expected."""

    def __init__(self, operation: str, status_code: int | None, message: str) -> None:
        super().__init__(f"{operation} failed (status {status_code}): {message}")
        self.operation = operation
        self.status_code = status_code
        self.message = message


def record_path(cve_id: str) -> str:
    """Path of a record in the repository: ``cves/2024/12xxx/CVE-2024-12345.json``."""
    match = CVE_ID.match(cve_id)
    if match is None:
        raise Cvelistv5APIError("read record", None, f"{cve_id!r} is not a CVE id")
    year, number = match.groups()
    return f"{CVES_DIRECTORY}/{year}/{int(number) // 1000}xxx/{cve_id}.json"


def parse_record_path(path: str) -> tuple[int, str] | None:
    """Year and CVE id of a record path, ``None`` for any other file
    (``delta.json``, ``deltaLog.json``...)."""
    match = RECORD_PATH.match(path)
    if match is None:
        return None
    return int(match.group(1)), match.group(2)


def _git_date(moment: datetime) -> str:
    """A date git parses without ambiguity, in UTC."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _error_message(error: GitCommandError) -> str:
    """The stderr of the command, without GitPython's decoration."""
    stderr = error.stderr if isinstance(error.stderr, str) else ""
    stderr = stderr.strip()
    if stderr.startswith("stderr: '") and stderr.endswith("'"):
        stderr = stderr[len("stderr: '") : -1].strip()
    return stderr or "no error message returned by git"


def _status(error: GitCommandError) -> int | None:
    return error.status if isinstance(error.status, int) else None


def _run(operation: str, command: Any, *args: str) -> str:
    """Run one git command, return its output or raise Cvelistv5APIError."""
    try:
        output = command(*args)
    except GitCommandError as error:
        raise Cvelistv5APIError(operation, _status(error), _error_message(error)) from error
    if not isinstance(output, str):
        raise Cvelistv5APIError(operation, 0, f"unexpected output {type(output).__name__}")
    return output


class Cvelistv5CveClient:
    def __init__(self, repo: Any, branch: str) -> None:
        """``repo`` is a GitPython ``Repo``, or a fake in unit tests.

        Its commands (``repo.git.<command>``) return their output as text,
        checked by each method."""
        self.repo = repo
        self.branch = branch
        self.ref = f"refs/remotes/{REMOTE}/{branch}"

    @classmethod
    def connect(cls, repo_url: str, local_path: Path, branch: str) -> "Cvelistv5CveClient":
        """Client on the clone in ``local_path``, cloned first when the
        directory is missing or empty (one commit, no blob, no checkout)."""
        try:
            if not local_path.exists() or not any(local_path.iterdir()):
                os.makedirs(local_path, exist_ok=True)
                repo = Repo.clone_from(
                    repo_url,
                    local_path,
                    branch=branch,
                    single_branch=True,
                    no_checkout=True,
                    depth=1,
                    filter="blob:none",
                )
            else:
                repo = Repo(local_path)
        except GitCommandError as error:
            raise Cvelistv5APIError("git clone", _status(error), _error_message(error)) from error
        except (InvalidGitRepositoryError, NoSuchPathError) as error:
            raise Cvelistv5APIError("open repository", None, f"{local_path} is not a git clone: {error}") from error
        return cls(repo, branch)

    def fetch(self, shallow_since: datetime) -> None:
        """Fetch the branch; a shallow clone gets its history back to ``shallow_since``."""
        shallow = _run(
            "git rev-parse", self.repo.git.rev_parse, "--is-shallow-repository"
        ).strip()
        if shallow not in ("true", "false"):
            raise Cvelistv5APIError("git rev-parse", 0, f"unexpected output {shallow!r}")
        options = [f"--shallow-since={_git_date(shallow_since)}"] if shallow == "true" else []
        refspec = f"+refs/heads/{self.branch}:{self.ref}"
        _run("git fetch", self.repo.git.fetch, *options, REMOTE, refspec)

    def last_commit_before(self, moment: datetime) -> str | None:
        """Sha of the last commit of the branch dated before ``moment``
        (commit date), ``None`` when the local history has none."""
        operation = "git rev-list"
        sha = _run(
            operation, self.repo.git.rev_list, "-1", f"--before={_git_date(moment)}", self.ref
        ).strip()
        if not sha:
            return None
        if not COMMIT_SHA.match(sha):
            raise Cvelistv5APIError(operation, 0, f"unexpected output {sha[:80]!r}")
        return sha

    def changed_paths(self, base: str | None) -> list[str]:
        """Paths under ``cves/`` added or modified between ``base`` and the
        fetched branch, sorted; every file of the branch when ``base`` is None."""
        output = _run(
            "git diff",
            self.repo.git.diff,
            "--name-only",
            "--no-renames",
            "--diff-filter=d",  # deleted files cannot be read
            base or EMPTY_TREE,
            self.ref,
            "--",
            f"{CVES_DIRECTORY}/",
        )
        return [line.strip() for line in output.splitlines() if line.strip()]

    def read_record(self, cve_id: str) -> dict[str, Any]:
        """Record of one CVE at the fetched branch; raise when unknown."""
        operation = "read record"
        path = record_path(cve_id)
        try:
            text = self.repo.git.show(f"{self.ref}:{path}")
        except GitCommandError as error:
            raise Cvelistv5APIError(
                operation, _status(error), f"{cve_id} not found ({_error_message(error)})"
            ) from error
        if not isinstance(text, str):
            raise Cvelistv5APIError(operation, 0, f"unexpected output {type(text).__name__}")
        try:
            record = json.loads(text)
        except json.JSONDecodeError as error:
            raise Cvelistv5APIError(operation, 0, f"{path} is not JSON: {error}") from error
        if not isinstance(record, dict):
            raise Cvelistv5APIError(operation, 0, f"{path} is not a JSON object")
        return record
