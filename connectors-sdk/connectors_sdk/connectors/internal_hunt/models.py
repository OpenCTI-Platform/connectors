"""What OpenCTI asks a hunt connector, and what the connector answers."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

MAX_HOSTS = 100
MAX_SUMMARY_LENGTH = 500


class _RequestModel(BaseModel):
    """A part of a request. Fields added by a later OpenCTI are ignored."""

    model_config = ConfigDict(frozen=True, extra="ignore", hide_input_in_errors=True)


class HuntValue(_RequestModel):
    """A value to search, e.g. an IPv4 address."""

    kind: str
    value: str


class HuntRule(_RequestModel):
    """A rule to translate or to run.

    Attributes:
        id: Identifies the rule in the report.
        language: `sigma`, or the language of a platform.
        content: The rule as it was written.
        query: The query approved in OpenCTI, run unchanged. None in a preparation.
    """

    id: str
    language: str
    content: str
    query: str | None = None


class HuntPeriod(_RequestModel):
    """The period to search."""

    start: AwareDatetime
    end: AwareDatetime
    days: int


class HuntLimits(_RequestModel):
    """The limits set by the OpenCTI administrator."""

    query_seconds: int = Field(default=600, gt=0)
    run_seconds: int = Field(default=3600, gt=0)
    events_per_query: int = Field(default=10000, gt=0)
    examples_per_item: int = Field(default=10, ge=0)


class HuntRequest(_RequestModel):
    """One request of OpenCTI: prepare the queries of the rules, or search."""

    mode: Literal["prepare", "run"]
    run_id: str
    values: list[HuntValue] = []
    rules: list[HuntRule] = []
    period: HuntPeriod
    limits: HuntLimits = HuntLimits()


@dataclass
class HuntExample:
    """An event of the platform, reduced to a few fields rendered as text."""

    index: str
    event_id: str
    summary: str
    timestamp: datetime | None = None
    host: str | None = None

    def to_input(self) -> dict[str, Any]:
        """Return the `HuntExampleInput` of the report."""
        return {
            "timestamp": _iso(self.timestamp),
            "host": self.host,
            "index": self.index,
            "event_id": self.event_id,
            "summary": self.summary[:MAX_SUMMARY_LENGTH],
        }


@dataclass
class HuntFinding:
    """What the search of one value or rule found.

    Attributes:
        query: The query of this item alone, that an analyst can run by hand.
        events_count: How many events match. 0 means not seen.
        host_events: How many of them on each host.
        incomplete: Why the search did not read everything, None when it did.
            An item that was not seen is then incomplete, never "not seen".
    """

    query: str | None = None
    events_count: int = 0
    host_events: dict[str, int] = field(default_factory=dict)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    examples: list[HuntExample] = field(default_factory=list)
    link: str | None = None
    incomplete: str | None = None

    def add(
        self,
        events: int,
        host: str | None = None,
        first_seen: datetime | None = None,
        last_seen: datetime | None = None,
    ) -> None:
        """Add matching events, e.g. those of one host."""
        self.events_count += events
        if host:
            # Platforms do not agree on the case of a host name.
            name = next(
                (h for h in self.host_events if h.lower() == host.lower()), host
            )
            self.host_events[name] = self.host_events.get(name, 0) + events
        dates = [d for d in (self.first_seen, first_seen) if d]
        self.first_seen = min(dates) if dates else None
        dates = [d for d in (self.last_seen, last_seen) if d]
        self.last_seen = max(dates) if dates else None

    def to_input(self) -> dict[str, Any]:
        """Return the part of the `HuntItemReportInput` that tells what was found."""
        hosts = sorted(self.host_events.items(), key=lambda host: (-host[1], host[0]))
        return {
            "status": "limit_reached" if self.incomplete else "searched",
            "error": self.incomplete,
            "query": self.query,
            "link": self.link,
            "events_count": self.events_count,
            "hosts_count": len(hosts),
            "hosts": [host for host, _ in hosts[:MAX_HOSTS]],
            "host_events": [
                {"host": host, "count": count} for host, count in hosts[:MAX_HOSTS]
            ],
            "first_seen": _iso(self.first_seen),
            "last_seen": _iso(self.last_seen),
            "examples": [example.to_input() for example in self.examples],
        }


def _iso(date: datetime | None) -> str | None:
    return date.astimezone(timezone.utc).isoformat() if date else None


def summarize_event(event: Mapping[str, Any], fields: list[str]) -> str:
    """Render the given fields of an event as one line of text."""
    return " · ".join(
        f"{name}: {event[name]}"
        for name in fields
        if event.get(name) not in (None, "", [])
    )[:MAX_SUMMARY_LENGTH]
