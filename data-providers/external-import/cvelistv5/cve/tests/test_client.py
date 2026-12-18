from datetime import UTC, datetime
from pathlib import Path

import pytest

from cvelistv5_cve import client as client_module
from cvelistv5_cve.client import (
    EMPTY_TREE,
    Cvelistv5APIError,
    Cvelistv5CveClient,
    parse_record_path,
    record_path,
)
from tests.fakes import SHA, FakeGit, FakeRepo, git_error, record, record_text

REF = "refs/remotes/origin/main"
MOMENT = datetime(2026, 11, 8, 14, 0, tzinfo=UTC)


def client(git: FakeGit) -> Cvelistv5CveClient:
    return Cvelistv5CveClient(FakeRepo(git=git), branch="main")


# --- ids and paths


@pytest.mark.parametrize(
    ("cve_id", "path"),
    [
        ("CVE-2024-12345", "cves/2024/12xxx/CVE-2024-12345.json"),
        ("CVE-2024-0001", "cves/2024/0xxx/CVE-2024-0001.json"),
        ("CVE-1999-1234", "cves/1999/1xxx/CVE-1999-1234.json"),
        ("CVE-2025-1000123", "cves/2025/1000xxx/CVE-2025-1000123.json"),
    ],
)
def test_record_path_and_back(cve_id: str, path: str) -> None:
    assert record_path(cve_id) == path
    assert parse_record_path(path) == (int(cve_id[4:8]), cve_id)


@pytest.mark.parametrize("path", ["cves/delta.json", "cves/deltaLog.json", "cves/2024/README.md"])
def test_other_files_are_not_records(path: str) -> None:
    assert parse_record_path(path) is None


def test_record_path_rejects_a_non_cve_id() -> None:
    with pytest.raises(Cvelistv5APIError):
        record_path("../../etc/passwd")


# --- connect


@pytest.fixture
def fake_repo_class(monkeypatch: pytest.MonkeyPatch) -> type[FakeRepo]:
    FakeRepo.clones.clear()
    FakeRepo.opened.clear()
    monkeypatch.setattr(client_module, "Repo", FakeRepo)
    return FakeRepo


def test_connect_clones_an_empty_directory(fake_repo_class: type[FakeRepo], tmp_path: Path) -> None:
    built = Cvelistv5CveClient.connect("https://example.com/cvelistV5.git", tmp_path / "clone", "main")

    assert isinstance(built.repo, FakeRepo)
    assert fake_repo_class.clones == [
        (
            "https://example.com/cvelistV5.git",
            tmp_path / "clone",
            {
                "branch": "main",
                "single_branch": True,
                "no_checkout": True,
                "depth": 1,
                "filter": "blob:none",
            },
        )
    ]


def test_connect_opens_an_existing_clone(fake_repo_class: type[FakeRepo], tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()

    Cvelistv5CveClient.connect("https://example.com/cvelistV5.git", tmp_path, "main")

    assert fake_repo_class.clones == []
    assert fake_repo_class.opened == [tmp_path]


# --- fetch


def test_fetch_a_shallow_clone_deepens_to_the_date() -> None:
    git = FakeGit(shallow=["true"])

    client(git).fetch(MOMENT)

    assert git.args_of("fetch") == [
        ("--shallow-since=2026-11-08T14:00:00Z", "origin", f"+refs/heads/main:{REF}")
    ]


def test_fetch_a_full_clone_fetches_only() -> None:
    git = FakeGit(shallow=["false"])

    client(git).fetch(MOMENT)

    assert git.args_of("fetch") == [("origin", f"+refs/heads/main:{REF}")]


def test_error_status_raises_with_message() -> None:
    git = FakeGit(fetches=[git_error(128, "fatal: unable to access 'https://...': 503")])

    with pytest.raises(Cvelistv5APIError) as error:
        client(git).fetch(MOMENT)

    assert error.value.operation == "git fetch"
    assert error.value.status_code == 128
    assert "503" in error.value.message
    assert "stderr:" not in error.value.message


def test_error_without_usable_message_still_raises() -> None:
    git = FakeGit(fetches=[git_error(1, "")])

    with pytest.raises(Cvelistv5APIError) as error:
        client(git).fetch(MOMENT)

    assert error.value.status_code == 1
    assert error.value.message == "no error message returned by git"


def test_unexpected_shallow_answer_raises() -> None:
    with pytest.raises(Cvelistv5APIError):
        client(FakeGit(shallow=["maybe"])).fetch(MOMENT)


# --- last_commit_before


def test_last_commit_before_returns_the_sha() -> None:
    git = FakeGit(rev_lists=[SHA + "\n"])

    assert client(git).last_commit_before(MOMENT) == SHA
    assert git.args_of("rev_list") == [("-1", "--before=2026-11-08T14:00:00Z", REF)]


def test_last_commit_before_none_when_no_commit() -> None:
    assert client(FakeGit(rev_lists=[""])).last_commit_before(MOMENT) is None


def test_last_commit_before_unexpected_output_raises() -> None:
    with pytest.raises(Cvelistv5APIError):
        client(FakeGit(rev_lists=["warning: something odd"])).last_commit_before(MOMENT)


# --- changed_paths


def test_changed_paths_lists_the_diff() -> None:
    git = FakeGit(diffs=["cves/2024/0xxx/CVE-2024-0001.json\ncves/deltaLog.json\n"])

    paths = client(git).changed_paths(SHA)

    assert paths == ["cves/2024/0xxx/CVE-2024-0001.json", "cves/deltaLog.json"]
    assert git.args_of("diff") == [
        ("--name-only", "--no-renames", "--diff-filter=d", SHA, REF, "--", "cves/")
    ]


def test_changed_paths_without_base_diffs_against_the_empty_tree() -> None:
    git = FakeGit(diffs=[""])

    assert client(git).changed_paths(None) == []
    assert git.args_of("diff")[0][3] == EMPTY_TREE


def test_changed_paths_unexpected_output_raises() -> None:
    with pytest.raises(Cvelistv5APIError):
        client(FakeGit(diffs=[None])).changed_paths(SHA)


# --- read_record


def test_read_record_returns_the_record() -> None:
    path = f"{REF}:cves/2024/12xxx/CVE-2024-12345.json"
    git = FakeGit(shows={path: record_text(record("CVE-2024-12345"))})

    assert client(git).read_record("CVE-2024-12345")["cveMetadata"]["cveId"] == "CVE-2024-12345"
    assert git.args_of("show") == [(path,)]


def test_read_record_unknown_id_raises() -> None:
    with pytest.raises(Cvelistv5APIError, match="not found") as error:
        client(FakeGit()).read_record("CVE-2099-0001")

    assert error.value.status_code == 128


@pytest.mark.parametrize("text", ["not json", "[1, 2]"])
def test_read_record_not_an_object_raises(text: str) -> None:
    git = FakeGit(shows={f"{REF}:cves/2024/0xxx/CVE-2024-0001.json": text})

    with pytest.raises(Cvelistv5APIError):
        client(git).read_record("CVE-2024-0001")
