"""Models of the InternetData API answers, as the API sends them."""

from pydantic import BaseModel, Field


class Detection(BaseModel):
    """The detail of one detection: empty when its flag is false."""

    provider: str | None = Field(
        description="The provider's identifier, e.g. `nordvpn`.", default=None
    )
    provider_name: str | None = Field(
        description="The provider's display name, e.g. `NordVPN`.", default=None
    )
    confidence: str | None = Field(
        description="`low`, `medium` or `high`.", default=None
    )
    last_seen: str | None = Field(
        description="The date the address was last seen as such.", default=None
    )


class Location(BaseModel):
    """Where the address is: the country without a paid key, the city with one."""

    country: str | None = Field(description="ISO 3166-1 alpha-2 code.", default=None)
    country_name: str | None = Field(description="The country's name.", default=None)
    region: str | None = Field(description="The region (paid key).", default=None)
    city: str | None = Field(description="The city (paid key).", default=None)


class Place(BaseModel):
    """The venue the address's network serves, such as an airport or a campus (paid key)."""

    category: str | None = Field(
        description="The kind of place, e.g. `university`.", default=None
    )
    name: str | None = Field(description="The place's name.", default=None)


class ASN(BaseModel):
    """The autonomous system that announces the address."""

    asn: int | None = Field(description="The AS number.", default=None)
    name: str | None = Field(description="The AS name.", default=None)
    domain: str | None = Field(description="The AS domain.", default=None)
    prefix: str | None = Field(description="The announced prefix.", default=None)


class Company(BaseModel):
    """The organization the address is registered to (paid key)."""

    name: str | None = Field(description="The organization's name.", default=None)
    domain: str | None = Field(description="The organization's domain.", default=None)


class Abuse(BaseModel):
    """Who to reach about abuse from the address (paid key)."""

    email: str | None = Field(description="The abuse mailbox.", default=None)
    name: str | None = Field(description="The contact's name.", default=None)
    network: str | None = Field(
        description="The range the contact covers.", default=None
    )


class IPAnswer(BaseModel):
    """The answer of `GET /{ip}`. A flag the answer leaves out was not checked."""

    ip: str = Field(description="The address looked up.")
    is_bogon: bool | None = Field(
        description="A private or reserved address.", default=None
    )
    is_vpn: bool | None = Field(description="A VPN's exit (paid key).", default=None)
    is_relay: bool | None = Field(
        description="A privacy relay's exit, e.g. iCloud Private Relay.", default=None
    )
    is_tor: bool | None = Field(description="A Tor node.", default=None)
    is_resproxy: bool | None = Field(
        description="A residential proxy's exit (paid key).", default=None
    )
    is_dcproxy: bool | None = Field(
        description="A datacenter proxy's exit (paid key).", default=None
    )
    is_mobproxy: bool | None = Field(
        description="A mobile proxy's exit (paid key).", default=None
    )
    is_ispproxy: bool | None = Field(
        description="An ISP proxy's exit (paid key).", default=None
    )
    is_pubproxy: bool | None = Field(
        description="An open public proxy (paid key).", default=None
    )
    is_hosting: bool | None = Field(
        description="A hosting or cloud address (paid key).", default=None
    )
    is_cdn: bool | None = Field(description="A CDN address (paid key).", default=None)
    is_bot: bool | None = Field(
        description="A known bot or crawler (paid key).", default=None
    )
    vpn: Detection | None = None
    relay: Detection | None = None
    tor: Detection | None = None
    resproxy: Detection | None = None
    dcproxy: Detection | None = None
    mobproxy: Detection | None = None
    ispproxy: Detection | None = None
    pubproxy: Detection | None = None
    hosting: Detection | None = None
    cdn: Detection | None = None
    bot: Detection | None = None
    location: Location | None = None
    place: Place | None = None
    asn: ASN | None = None
    company: Company | None = None
    abuse: Abuse | None = None
    hostname: str | None = Field(description="The reverse DNS hostname.", default=None)
    cap_reached: bool | None = Field(
        description=(
            "`true` when the quota is used and the answer holds only the basics. "
            "No API sends it since 2026-12-04."
        ),
        default=None,
    )
