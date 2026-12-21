"""Typed models of the Rogue22 API responses.

`IPProfile` describes the response of `GET /v1/ip/{ip}`. The client validates
each response with it, so an unexpected shape fails early with a clear error.
Only the fields the connector uses are declared: Pydantic ignores the others.

The attacker-controlled fields of the API (`recent_attacks[].username`,
`top_usernames[].name`) are deliberately not declared, so they never reach
OpenCTI.
"""

from pydantic import BaseModel, Field


class NetworkInfo(BaseModel):
    """Who runs the network of the address (DB-IP Lite data, CC BY 4.0)."""

    asn: int | None = Field(description="Autonomous system number.", default=None)
    org: str | None = Field(
        description="Operator of the autonomous system.", default=None
    )
    country: str | None = Field(description="ISO 3166 country code.", default=None)
    country_name: str | None = Field(description="Country name.", default=None)


class ExternalLists(BaseModel):
    """What the public blocklists tracked by Rogue22 say about the address."""

    lists: list[str] = Field(
        description="Names of the lists that carry it.", default=[]
    )


class SeenFrom(BaseModel):
    """Where in the world Rogue22 sensors saw the address."""

    region: str = Field(description="Region of the sensors.")
    sensors: int = Field(description="Number of sensors in that region.", default=0)
    attempts: int = Field(description="Login attempts seen there.", default=0)


class IPProfile(BaseModel):
    """The response of `GET /v1/ip/{ip}`."""

    ip: str = Field(description="The IP address.")
    threat: bool = Field(description="True if Rogue22 saw it attacking SSH.")
    confidence: int = Field(description="Confidence from 0 to 100.", default=0)
    attempts: int = Field(description="Login attempts seen.", default=0)
    weighted_attempts: float | None = Field(
        description="Attempts after discounting known users.", default=None
    )
    sensors: int = Field(description="Independent sensors that saw it.", default=0)
    days_active: int | None = Field(description="Days with attempts.", default=None)
    first_seen: str | None = Field(description="First seen (date).", default=None)
    last_seen: str | None = Field(description="Last seen (timestamp).", default=None)
    window_days: int | None = Field(
        description="Days of history covered.", default=None
    )
    network: str | None = Field(description="The /24 or /48 block.", default=None)
    network_info: NetworkInfo = Field(default_factory=NetworkInfo)
    external: ExternalLists = Field(default_factory=ExternalLists)
    seen_from: list[SeenFrom] = Field(default=[])
