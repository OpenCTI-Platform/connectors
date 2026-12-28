"""Models of what the HC IntelLab Data API returns in STIX 2.1 format."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Pagination(BaseModel):
    """Where this page sits in the results."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    total: int
    limit: int
    offset: int
    next_offset: int | None = Field(default=None, alias="nextOffset")


class DeletedEntity(BaseModel):
    """An entity deleted in HC IntelLab since the last sync."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    id: str
    deleted_at: datetime | None = Field(default=None, alias="deletedAt")
    stix_id: str = Field(alias="stixId")


class Sync(BaseModel):
    """When this sync started, to pass as `updatedSince` next time."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    synced_at: datetime = Field(alias="syncedAt")
    updated_since: datetime | None = Field(default=None, alias="updatedSince")
    deleted: list[DeletedEntity] = Field(default_factory=list)


class DataApiPage(BaseModel):
    """One page: a STIX 2.1 bundle plus HC IntelLab's paging and sync fields."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    type: str
    id: str
    objects: list[dict[str, Any]] = Field(default_factory=list)
    pagination: Pagination = Field(alias="x_hc_pagination")
    sync: Sync = Field(alias="x_hc_sync")
