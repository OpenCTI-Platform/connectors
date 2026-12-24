"""Models of the IP Intelligence API answer (`GET /v1/ip/{ip}`).

Only the fields the connector reads are declared: the others are ignored.
Field names are the API's.
"""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    Field,
    ValidationInfo,
    field_validator,
)


def _empty_list(value: Any) -> Any:
    return [] if value is None else value


StringList = Annotated[list[str], BeforeValidator(_empty_list)]


def iso(value: datetime | None) -> str | None:
    """Write a UTC time the way the API does (`2026-12-07T03:00:00Z`)."""
    if value is None:
        return None
    return value.isoformat().replace("+00:00", "Z")


class AutonomousSystemAnswer(BaseModel):
    number: int | None = Field(description="AS number.", default=None)
    name: str | None = Field(description="AS name.", default=None)


class Window(BaseModel):
    hours: int | None = Field(
        description="Length of the evidence window in hours.", default=None
    )


class C2Sample(BaseModel):
    sha256: str | None = Field(
        description="SHA-256 of the sample.",
        default=None,
        pattern=r"^[0-9a-fA-F]{64}$",
    )
    sha1: str | None = Field(
        description="SHA-1 of the sample.", default=None, pattern=r"^[0-9a-fA-F]{40}$"
    )
    md5: str | None = Field(
        description="MD5 of the sample.", default=None, pattern=r"^[0-9a-fA-F]{32}$"
    )


class C2(BaseModel):
    samples: Annotated[list[C2Sample], BeforeValidator(_empty_list)] = Field(
        description="Malware samples served by or downloaded from the address, "
        "once for each C2 that served them.",
        default=[],
    )


class IPAnswer(BaseModel):
    """The answer for one address."""

    ip: str = Field(description="The address looked up.")
    verdict: Literal["malicious", "suspicious", "known_service", "not_seen"] = Field(
        description="The verdict."
    )
    score: int = Field(
        description="0 to 100, ranks addresses within one verdict.", default=0
    )
    reasons: StringList = Field(description="Reasons for the verdict.", default=[])
    earlier_reasons: StringList = Field(
        description="Reasons that applied earlier in the window.", default=[]
    )
    window: Window | None = Field(description="The evidence window.", default=None)
    first_seen: AwareDatetime | None = Field(
        description="First sighting in the window.", default=None
    )
    last_seen: AwareDatetime | None = Field(
        description="Last sighting in the window.", default=None
    )
    valid_until: AwareDatetime | None = Field(
        description="When the verdict ends without new evidence.", default=None
    )
    country: str | None = Field(description="ISO 3166 country code.", default=None)
    asn: AutonomousSystemAnswer | None = Field(
        description="The autonomous system.", default=None
    )
    c2: C2 | None = Field(description="Botnet C2 context.", default=None)
    evidence_url: str | None = Field(
        description="Page with the evidence behind the verdict.", default=None
    )

    @field_validator("valid_until")
    @classmethod
    def _after_last_seen(
        cls, value: datetime | None, info: ValidationInfo
    ) -> datetime | None:
        """The indicator runs from `last_seen` to `valid_until`: an answer ends after it."""
        last_seen = info.data.get("last_seen")
        if value is None or last_seen is None:
            return value
        try:
            if value > last_seen:
                return value
        except OverflowError:
            pass
        raise ValueError("valid_until is not after last_seen")
