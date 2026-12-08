"""Settings of the cvelistV5 CVE provider, read from the environment."""

from datetime import datetime
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_START_YEAR = 1999  # first CVE year


class Cvelistv5CveSettings(BaseSettings):
    """Each field is read from the environment variable named in its alias, so
    that a validation error names the variable to set.

    The source is a public git repository: there is no secret.
    """

    model_config = SettingsConfigDict(populate_by_name=True)

    repo_url: str = Field(
        default="https://github.com/CVEProject/cvelistV5.git",
        validation_alias="CVELISTV5_REPO_URL",
        description="Git repository to clone and fetch (can point to an internal mirror).",
    )
    repo_branch: str = Field(
        default="main",
        validation_alias="CVELISTV5_REPO_BRANCH",
        description="Branch to follow.",
    )
    local_path: Path = Field(
        default=Path("/opt/cvelistV5"),
        validation_alias="CVELISTV5_LOCAL_PATH",
        description="Directory of the local clone; cloned when missing or empty.",
    )
    history_start_year: int = Field(
        default=2024,
        ge=MIN_START_YEAR,
        validation_alias="CVELISTV5_HISTORY_START_YEAR",
        description="Oldest year of CVE ids to return (cves/<year>/ folders).",
    )
    cve_start_date: datetime | None = Field(
        default=None,
        validation_alias="CVELISTV5_CVE_START_DATE",
        description="Start of the first poll (ISO 8601). Default: 30 days before the first poll.",
    )
