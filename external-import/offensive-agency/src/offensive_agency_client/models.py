"""Raw models of the offensive.agency API v1 responses.

Only the fields the connector uses are declared: extra fields are ignored.
"""

from datetime import date
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, Field

Level = Literal["confirmed", "probable"]

ItemT = TypeVar("ItemT", bound=BaseModel)


class Agent(BaseModel):
    """An offensive AI agent, as listed by `/agents`."""

    slug: str
    name: str
    summary: str | None = None
    repository: str | None = None


class HostAgent(BaseModel):
    """An agent detected on a host."""

    slug: str
    name: str
    level: Level
    families: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)


class Network(BaseModel):
    """Network information of a host."""

    asn: str | None = None
    country: str | None = None
    kind: str | None = None
    org: str | None = None


class Cohosting(BaseModel):
    """Other services seen on the same IP as an agent."""

    c2: list[str] = Field(default_factory=list)


class Host(BaseModel):
    """An IP running an exposed agent, as listed by `/hosts`."""

    ip: str
    first_seen: date
    last_seen: date
    agents: list[HostAgent] = Field(default_factory=list)
    network: Network = Field(default_factory=Network)
    cohosting: Cohosting = Field(default_factory=Cohosting)
    clusters: list[str] = Field(default_factory=list)


class Domain(BaseModel):
    """A domain name serving an agent, as listed by `/domains`."""

    name: str
    first_seen: date
    last_seen: date
    agents: dict[str, Level] = Field(default_factory=dict)
    ips: list[str] = Field(default_factory=list)
    behind_cdn: bool = False


class PageMeta(BaseModel):
    """Metadata of a paginated answer."""

    ref_day: date
    total: int | None = None
    next: str | None = None


class Page(BaseModel, Generic[ItemT]):
    """One page of a paginated answer."""

    data: list[ItemT]
    meta: PageMeta
