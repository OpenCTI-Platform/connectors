from pathlib import Path

import pytest
from pydantic import ValidationError

from cvelistv5_cve.settings import Cvelistv5CveSettings

VARIABLES = (
    "CVELISTV5_REPO_URL",
    "CVELISTV5_REPO_BRANCH",
    "CVELISTV5_LOCAL_PATH",
    "CVELISTV5_HISTORY_START_YEAR",
    "CVELISTV5_CVE_START_DATE",
)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in VARIABLES:
        monkeypatch.delenv(name, raising=False)


def test_settings_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CVELISTV5_REPO_URL", "https://git.example.com/cvelistV5.git")
    monkeypatch.setenv("CVELISTV5_REPO_BRANCH", "develop")
    monkeypatch.setenv("CVELISTV5_LOCAL_PATH", "/data/cvelistV5")
    monkeypatch.setenv("CVELISTV5_HISTORY_START_YEAR", "2020")
    monkeypatch.setenv("CVELISTV5_CVE_START_DATE", "2026-01-01T00:00:00Z")

    settings = Cvelistv5CveSettings()

    assert settings.repo_url == "https://git.example.com/cvelistV5.git"
    assert settings.repo_branch == "develop"
    assert settings.local_path == Path("/data/cvelistV5")
    assert settings.history_start_year == 2020
    assert settings.cve_start_date is not None
    assert settings.cve_start_date.year == 2026


def test_defaults() -> None:
    settings = Cvelistv5CveSettings()

    assert settings.repo_url == "https://github.com/CVEProject/cvelistV5.git"
    assert settings.repo_branch == "main"
    assert settings.local_path == Path("/opt/cvelistV5")
    assert settings.history_start_year == 2024
    assert settings.cve_start_date is None


def test_invalid_value_names_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CVELISTV5_HISTORY_START_YEAR", "1990")  # before the first CVE year

    with pytest.raises(ValidationError) as error:
        Cvelistv5CveSettings()

    assert "CVELISTV5_HISTORY_START_YEAR" in str(error.value)


def test_no_secret_setting() -> None:
    # The source is a public git repository: nothing to mask.
    fields = Cvelistv5CveSettings.model_fields.values()

    assert all("Secret" not in str(field.annotation) for field in fields)
