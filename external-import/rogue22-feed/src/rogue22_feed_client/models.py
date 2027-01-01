"""Typed models of the Rogue22 STIX feed.

The feed (`GET /v1/feed/daily.stix.json`) is a STIX 2.1 bundle. The connector
only reads its indicators; each one is reduced to a `FeedIndicator`.
"""

import re
from datetime import datetime

from pydantic import AwareDatetime, BaseModel, Field

# The only pattern Rogue22 publishes: one address per indicator.
PATTERN_RE = re.compile(r"^\[(ipv4|ipv6)-addr:value = '([^']+)'\]$")


class FeedIndicator(BaseModel):
    """One SSH attacker address of the feed."""

    ip: str = Field(description="The IP address.")
    version: int = Field(description="4 or 6.")
    score: int = Field(description="Rogue22 confidence, 0 to 100.", default=0)
    attempts: int = Field(description="Login attempts seen.", default=0)
    sensors: int = Field(description="Independent sensors that saw it.", default=0)
    description: str | None = Field(description="Rogue22's summary.", default=None)
    valid_from: AwareDatetime | None = Field(default=None)
    valid_until: AwareDatetime | None = Field(default=None)

    @classmethod
    def from_stix(cls, obj: dict) -> "FeedIndicator | None":
        """Build one from a STIX indicator, or `None` if it is not one we understand."""
        match = PATTERN_RE.match(str(obj.get("pattern", "")))
        if obj.get("type") != "indicator" or not match:
            return None
        return cls(
            ip=match.group(2),
            version=6 if match.group(1) == "ipv6" else 4,
            score=int(obj.get("confidence") or 0),
            attempts=int(obj.get("x_rogue22_attempts") or 0),
            sensors=int(obj.get("x_rogue22_sensors") or 0),
            description=obj.get("description"),
            valid_from=_when(obj.get("valid_from")),
            valid_until=_when(obj.get("valid_until")),
        )


def _when(value: str | None) -> datetime | None:
    """Parse a STIX timestamp, or `None`."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
