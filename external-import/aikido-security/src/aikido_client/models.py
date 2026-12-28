"""Raw records returned by the Aikido public API (not STIX)."""

from datetime import datetime

from pydantic import BaseModel, Field


class MalwarePackage(BaseModel):
    """One record of the malware feed (`GET /research/malware/packages`).

    The API returns the dates as epoch seconds; pydantic parses them into
    timezone-aware UTC datetimes.
    """

    id: int = Field(description="Stable Aikido identifier of the record.")
    ecosystem: str = Field(description="Package ecosystem, e.g. `npm` or `pypi`.")
    package_name: str = Field(description="Name of the package.")
    version: str | None = Field(
        default=None,
        description="Affected version, `*` when every version is malicious.",
    )
    status: str = Field(description="`MALWARE`, `TELEMETRY` or `PROTESTWARE`.")
    release_date: datetime | None = Field(
        default=None, description="Release date of the package version."
    )
    detected_on: datetime | None = Field(
        default=None, description="Date Aikido flagged the package."
    )
    last_updated: datetime = Field(
        description="Last update of the record. The feed is sorted on it, newest first."
    )
    reasons: list[str] | None = Field(
        default=None,
        description="Markdown write-ups explaining the verdict.",
    )
