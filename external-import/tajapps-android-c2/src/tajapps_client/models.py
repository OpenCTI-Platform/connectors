"""What the two feeds return, read into one model.

The free feed and the real-time API describe the same indicators with slightly
different field names. Both are converted to `FeedIndicator`, so the rest of the
connector does not need to know where an indicator came from.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

IndicatorClass = Literal["c2", "delivery", "payload"]
Status = Literal["live", "dead", "withdrawn"]
ValueType = Literal["domain", "ipv4", "ipv4_port", "ipv6", "ipv6_port", "url", "sha256"]


def _as_utc(value: datetime) -> datetime:
    """A date without a time zone is in UTC, like every date of the feeds."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


UtcDatetime = Annotated[datetime, AfterValidator(_as_utc)]

_FREE_FEED_TYPES = {"ip": "ipv4", "ip:port": "ipv4_port"}


class Brand(BaseModel):
    """The brand a fake app pretends to be. The feed names it only when it is proven."""

    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1)
    country: str = ""
    """ISO 3166 code, empty for a worldwide brand."""


class FeedIndicator(BaseModel):
    """One indicator, whichever feed it came from."""

    model_config = ConfigDict(frozen=True)

    value: str = Field(min_length=1)
    value_type: ValueType
    indicator_class: IndicatorClass
    status: Status
    family: str | None = None
    certainty: int = Field(default=80, ge=0, le=100)
    """How sure the feed is, from 0 to 100."""
    revivals: int = Field(default=0, ge=0)
    """How many times it came back after it was over."""
    first_seen: UtcDatetime | None = None
    last_seen: UtcDatetime | None = None
    ended_at: UtcDatetime | None = None
    """When it stopped being live, or when it was withdrawn."""
    valid_until: UtcDatetime | None = None
    countries: list[str] = Field(default_factory=list)
    apk_sha256: list[str] = Field(default_factory=list)
    """The APKs that use this C2 server, or that this site delivers."""
    brands: list[Brand] = Field(default_factory=list)
    evidence_url: str | None = None
    """The page of the feed with the pictures and the proof."""
    malwarebazaar_url: str | None = None
    """The page of the APK on MalwareBazaar, once the file is there."""
    shareable: bool = False
    """TLP:CLEAR if true, TLP:AMBER otherwise."""

    @classmethod
    def from_free_feed(cls, row: dict[str, Any]) -> FeedIndicator:
        """Read a row of the free feed. Everything in it is public."""
        dead = row["status"] != "live"
        return cls(
            value=row["value"],
            value_type=_FREE_FEED_TYPES.get(row["type"], row["type"]),
            indicator_class=row["class"],
            status="dead" if dead else "live",
            family=_family(row.get("family")),
            certainty=_or_default(row.get("confidence"), 80),
            revivals=_revivals(row),
            first_seen=row.get("first_seen"),
            last_seen=row.get("last_seen"),
            ended_at=(row.get("last_seen") or row.get("first_seen")) if dead else None,
            countries=row.get("countries") or [],
            apk_sha256=_apks(row, row.get("delivers") or []),
            brands=_brands(row),
            evidence_url=row.get("evidence_url"),
            malwarebazaar_url=row.get("malwarebazaar"),
            shareable=True,
        )

    @classmethod
    def from_free_feed_withdrawal(cls, row: dict[str, Any]) -> FeedIndicator:
        """Read an entry of the free feed's list of withdrawn values."""
        return cls(
            value=row["value"],
            value_type=_FREE_FEED_TYPES.get(row["type"], row["type"]),
            indicator_class=row["class"],
            status="withdrawn",
            ended_at=row["withdrawn_at"],
            shareable=True,
        )

    @classmethod
    def from_real_time(cls, row: dict[str, Any]) -> FeedIndicator:
        """Read a row of the real-time API."""
        if row.get("revoked"):
            status, ended_at = "withdrawn", row.get("modified_at")
        elif row.get("state") == "live":
            status, ended_at = "live", None
        else:
            status, ended_at = "dead", row.get("valid_until") or row.get("last_seen")
        linked = [
            link["value"]
            for link in row.get("links") or []
            if link.get("indicator_class") == "payload"
        ]
        return cls(
            value=row["value"],
            value_type=row["value_type"],
            indicator_class=row["indicator_class"],
            status=status,
            family=_family(row.get("malpedia") or row.get("family")),
            certainty=_or_default(row.get("confidence"), 80),
            revivals=_revivals(row),
            first_seen=row.get("first_seen") or row.get("valid_from"),
            last_seen=row.get("last_seen"),
            ended_at=ended_at,
            valid_until=row.get("valid_until") if status == "live" else None,
            countries=row.get("target_countries") or [],
            apk_sha256=_apks(row, linked),
            brands=_brands(row),
            evidence_url=row.get("evidence_url"),
            malwarebazaar_url=row.get("malwarebazaar"),
            shareable=row.get("tlp") == "clear",
        )


class FreeFeed(BaseModel):
    """The free feed file."""

    generated_at: UtcDatetime
    rows: list[dict[str, Any]] = Field(alias="iocs")
    withdrawn: list[dict[str, Any]] = Field(default_factory=list)


class RealTimePage(BaseModel):
    """One page of the real-time API."""

    rows: list[dict[str, Any]] = Field(alias="indicators")
    next_cursor: str | None = Field(default=None, alias="next")
    resume_cursor: str | None = Field(default=None, alias="resume")


def _family(name: str | None) -> str | None:
    """The feeds say "Unknown" when the family is not identified."""
    name = (name or "").strip()
    return None if name.lower() in ("", "unknown") else name


def _brands(row: dict[str, Any]) -> list[Brand]:
    """The proven brands of a row. Older rows do not have the field."""
    return [
        Brand(name=brand["name"], country=brand.get("country") or "")
        for brand in row.get("impersonates") or []
        if isinstance(brand, dict) and brand.get("name")
    ]


def _or_default(value: int | None, default: int) -> int:
    return default if value is None else value


def _revivals(row: dict[str, Any]) -> int:
    """The number of revivals, or 1 when the feed only says that there was one."""
    return row.get("revivals") or int(bool(row.get("revived")))


def _apks(row: dict[str, Any], linked: list[str]) -> list[str]:
    """The APKs linked to a server or a site, without duplicates, in a stable order."""
    apks = dict.fromkeys(linked)
    if row.get("sample_sha256"):
        apks.setdefault(row["sample_sha256"])
    apks.pop(row["value"], None)
    return list(apks)
