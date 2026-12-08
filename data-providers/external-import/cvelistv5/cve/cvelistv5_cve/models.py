"""Native data model: a CVE JSON 5.x record as stored in cvelistV5."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CveMetadata(BaseModel):
    """``cveMetadata`` of a record; other metadata fields are kept as received."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    cve_id: str = Field(alias="cveId")
    state: str  # PUBLISHED, REJECTED (RESERVED in older records)
    date_updated: datetime | None = Field(default=None, alias="dateUpdated")
    date_published: datetime | None = Field(default=None, alias="datePublished")
    date_reserved: datetime | None = Field(default=None, alias="dateReserved")


class CveRecord(BaseModel):
    """Full CVE record (file ``cves/<year>/<NNxxx>/<CVE id>.json``).

    Only the fields the provider relies on are typed; every other field of the
    record is kept as received (``extra="allow"``). ``containers`` (``cna`` and
    ``adp``) is kept as a plain object for the transform to read.
    """

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    data_type: str | None = Field(default=None, alias="dataType")
    data_version: str | None = Field(default=None, alias="dataVersion")
    cve_metadata: CveMetadata = Field(alias="cveMetadata")
    containers: dict[str, Any] = Field(default_factory=dict)

    @property
    def id(self) -> str:
        """The CVE id, the natural id of the record."""
        return self.cve_metadata.cve_id
