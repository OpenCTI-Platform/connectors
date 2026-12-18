from datetime import UTC, datetime, timedelta
from importlib.metadata import entry_points
from pathlib import Path

import pytest
from pydantic import ValidationError

from cvelistv5_cve import client as client_module
from cvelistv5_cve.client import Cvelistv5APIError, Cvelistv5CveClient
from cvelistv5_cve.provider import (
    HISTORY_MARGIN,
    POLL_OVERLAP,
    Cvelistv5CveDataProvider,
)
from cvelistv5_cve.settings import Cvelistv5CveSettings
from tests.fakes import SHA, FakeGit, FakeRepo, git_error, record, record_text

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
CURSOR = datetime(2026, 12, 1, tzinfo=UTC)
REF = "refs/remotes/origin/main"


def provider(
    git: FakeGit, start_date: datetime | None = None, start_year: int = 2024
) -> Cvelistv5CveDataProvider:
    return Cvelistv5CveDataProvider(
        client=Cvelistv5CveClient(FakeRepo(git=git), branch="main"),
        start_date=start_date,
        start_year=start_year,
        now=lambda: NOW,
    )


def git_date(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def diff(*paths: str) -> str:
    return "\n".join(paths) + "\n"


# --- poll_new_ids


def test_poll_lists_the_records_changed_since_the_cursor() -> None:
    git = FakeGit(
        diffs=[
            diff(
                "cves/2024/0xxx/CVE-2024-0001.json",
                "cves/2025/12xxx/CVE-2025-12345.json",
                "cves/delta.json",
                "cves/deltaLog.json",
            )
        ]
    )

    result = provider(git).poll_new_ids(CURSOR)

    assert result.ids == ["CVE-2024-0001", "CVE-2025-12345"]
    assert git.args_of("fetch") == [
        (f"--shallow-since={git_date(CURSOR - HISTORY_MARGIN)}", "origin", f"+refs/heads/main:{REF}")
    ]
    assert git.args_of("rev_list") == [("-1", f"--before={git_date(CURSOR)}", REF)]
    assert git.args_of("diff")[0][3] == SHA


def test_poll_reads_every_changed_record() -> None:
    # No paging: the whole difference comes in one answer, however large.
    paths = [f"cves/2024/{n // 1000}xxx/CVE-2024-{n:04d}.json" for n in range(1, 2501)]

    result = provider(FakeGit(diffs=[diff(*paths)])).poll_new_ids(CURSOR)

    assert len(result.ids) == 2500
    assert result.ids[0] == "CVE-2024-0001"
    assert result.ids[-1] == "CVE-2024-2500"


def test_poll_returns_duplicate_ids_once() -> None:
    git = FakeGit(
        diffs=[
            diff(
                "cves/2024/0xxx/CVE-2024-0001.json",
                "cves/2024/0xxx/CVE-2024-0001.json",
                "cves/2024/0xxx/CVE-2024-0002.json",
            )
        ]
    )

    assert provider(git).poll_new_ids(CURSOR).ids == ["CVE-2024-0001", "CVE-2024-0002"]


def test_poll_skips_records_older_than_the_start_year() -> None:
    git = FakeGit(
        diffs=[diff("cves/2023/1xxx/CVE-2023-1234.json", "cves/2024/1xxx/CVE-2024-1234.json")]
    )

    assert provider(git, start_year=2024).poll_new_ids(CURSOR).ids == ["CVE-2024-1234"]


def test_poll_empty_difference_returns_no_id() -> None:
    assert provider(FakeGit(diffs=[""])).poll_new_ids(CURSOR).ids == []


def test_poll_without_commit_before_the_cursor_lists_every_record() -> None:
    git = FakeGit(rev_lists=[""], diffs=[diff("cves/2024/0xxx/CVE-2024-0001.json")])

    assert provider(git).poll_new_ids(CURSOR).ids == ["CVE-2024-0001"]
    assert git.args_of("diff")[0][3] == client_module.EMPTY_TREE


def test_poll_fetch_error_raises() -> None:
    git = FakeGit(fetches=[git_error(128, "fatal: unable to access")])

    with pytest.raises(Cvelistv5APIError):
        provider(git).poll_new_ids(CURSOR)


def test_poll_error_after_the_fetch_raises() -> None:
    git = FakeGit(diffs=[git_error(128, "fatal: bad object")])

    with pytest.raises(Cvelistv5APIError):
        provider(git).poll_new_ids(CURSOR)


def test_next_cursor_is_poll_start_minus_overlap() -> None:
    result = provider(FakeGit()).poll_new_ids(CURSOR)

    assert result.ids == []
    assert result.next_cursor == NOW - POLL_OVERLAP


def test_first_run_uses_the_configured_start_date() -> None:
    start = datetime(2026, 6, 1)  # no time zone: taken as UTC
    git = FakeGit()

    provider(git, start_date=start).poll_new_ids(None)

    assert git.args_of("rev_list") == [("-1", "--before=2026-06-01T00:00:00Z", REF)]


def test_first_run_without_start_date_looks_back_30_days() -> None:
    git = FakeGit()

    provider(git).poll_new_ids(None)

    assert git.args_of("rev_list") == [
        ("-1", f"--before={git_date(NOW - timedelta(days=30))}", REF)
    ]


# --- extract


def test_extract_known_cve() -> None:
    git = FakeGit(shows={f"{REF}:cves/2024/12xxx/CVE-2024-12345.json": record_text(record())})

    cve = provider(git).extract("CVE-2024-12345")

    assert cve.id == "CVE-2024-12345"
    assert cve.cve_metadata.state == "PUBLISHED"


def test_extract_unknown_cve_raises() -> None:
    with pytest.raises(Cvelistv5APIError):
        provider(FakeGit()).extract("CVE-2099-0001")


def test_extract_read_error_raises() -> None:
    git = FakeGit(
        shows={f"{REF}:cves/2024/0xxx/CVE-2024-0001.json": git_error(128, "fatal: could not fetch blob")}
    )

    with pytest.raises(Cvelistv5APIError):
        provider(git).extract("CVE-2024-0001")


def test_extract_invalid_record_raises() -> None:
    invalid = {"dataType": "CVE_RECORD", "cveMetadata": {"state": "PUBLISHED"}}
    git = FakeGit(shows={f"{REF}:cves/2024/0xxx/CVE-2024-0001.json": record_text(invalid)})

    with pytest.raises(ValidationError):
        provider(git).extract("CVE-2024-0001")


# --- construction and transform


def test_get_settings_type() -> None:
    assert Cvelistv5CveDataProvider.get_settings_type() is Cvelistv5CveSettings


def test_entry_point() -> None:
    [entry] = entry_points(group="stix_data_providers", name="cvelistv5-cve")

    assert entry.load() is Cvelistv5CveDataProvider


def test_from_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    FakeRepo.clones.clear()
    monkeypatch.setattr(client_module, "Repo", FakeRepo)
    settings = Cvelistv5CveSettings(
        repo_branch="develop",
        local_path=tmp_path / "clone",
        history_start_year=2020,
        cve_start_date=datetime(2026, 1, 1, tzinfo=UTC),
    )

    built = Cvelistv5CveDataProvider.from_settings(settings)

    assert isinstance(built.client, Cvelistv5CveClient)
    assert built.client.branch == "develop"
    assert built.start_date == datetime(2026, 1, 1, tzinfo=UTC)
    assert built.start_year == 2020
    assert FakeRepo.clones[0][1] == tmp_path / "clone"


def test_transform_gives_a_bundle() -> None:
    from cvelistv5_cve.models import CveRecord

    bundle = provider(FakeGit()).transform(CveRecord.model_validate(record()))
    assert [obj["type"] for obj in bundle["objects"]] == ["vulnerability"]


def test_name_names_the_source_and_the_stream() -> None:
    assert provider(FakeGit()).name == "cvelistV5 CVE records"
