"""Native data model: a CrowdStrike actor as the Intel API returns it."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class CrowdStrikeActor(BaseModel):
    """Full actor record, with the ATT&CK techniques CrowdStrike links to it.

    Only the fields the provider relies on are typed; every other field of the
    record is kept as received (``extra="allow"``).
    """

    model_config = ConfigDict(extra="allow")

    id: int
    name: str
    last_modified_date: datetime  # Unix timestamp in the payload
    slug: str | None = None
    description: str | None = None
    created_date: datetime | None = None
    ttp_ids: list[str] = Field(default_factory=list)
