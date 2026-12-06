"""Typed models of the SiberKapan API responses.

They describe the raw data as the API sends it. Only the fields the
connector uses are declared: Pydantic ignores the other ones.
"""

from pydantic import BaseModel, Field


class NoiseInfo(BaseModel):
    """Background noise of an IP address over the last 90 days."""

    noise_score: int | None = Field(description="Noise score, 0-100.", default=None)
    noise_class: str | None = Field(
        description="Noise class: mass, focused or opportunistic.", default=None
    )


class IPRecord(BaseModel):
    """The response of `GET /api/v1/ip/{ip}` for a listed IP address."""

    ip: str = Field(description="The IP address.")
    score: int = Field(description="SiberKapan threat score, 0-100.")
    attack_types: list[str] = Field(
        description="Attack types observed by SiberKapan sensors.", default=[]
    )
    asn: str | int | None = Field(
        description="Autonomous system number, with or without the AS prefix.",
        default=None,
    )
    asn_org: str | None = Field(
        description="Name of the autonomous system.", default=None
    )
    noise: NoiseInfo | None = Field(description="Background noise.", default=None)
    siberkapan_url: str | None = Field(
        description="URL of the IP page on siberkapan.org.", default=None
    )


class DomainMatch(BaseModel):
    """A SiberKapan domain record matching the queried value."""

    indicator: str = Field(description="The listed domain.")
    match: str = Field(
        description="`exact` if the record is the queried host, `parent` if it is a parent domain."
    )
    category: str | None = Field(description="Category code.", default=None)
    category_desc: str | None = Field(
        description="Category in plain English, such as Phishing.", default=None
    )
    criticality_level: int | None = Field(
        description="Criticality level of the record.", default=None
    )
    source: str | None = Field(
        description="Origin of the record: siberkapan or usom.", default=None
    )


class DomainLookup(BaseModel):
    """The response of `GET /api/v1/domain?q=...`."""

    host: str = Field(description="The host SiberKapan looked up.")
    listed: bool = Field(description="Whether at least one record matches.")
    matches: list[DomainMatch] = Field(description="The matching records.", default=[])
    reference: str | None = Field(
        description="URL of the SiberKapan phishing feed page.", default=None
    )
