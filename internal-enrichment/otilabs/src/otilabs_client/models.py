"""Models of the OTI Labs API answers.

Each section is looked up on its own. One that failed holds an `error` and the
rest of the answer is still good.
"""

from typing import Any

from pydantic import BaseModel, Field, model_validator


class Section(BaseModel):
    """What every section of the answer can hold."""

    error: str | None = Field(description="Why the section failed.", default=None)

    @model_validator(mode="before")
    @classmethod
    def _drop_nulls(cls, data: Any) -> Any:
        """Read a `null` as a value the answer leaves out, so lists stay lists."""
        if isinstance(data, dict):
            return {key: value for key, value in data.items() if value is not None}
        return data


class Network(BaseModel):
    """The network that announces an address."""

    asn: int | None = Field(description="The AS number.", default=None)
    as_name: str | None = Field(description="The AS name.", default=None)
    network: str | None = Field(description="The organization's name.", default=None)


class Dns(Section):
    """The DNS records of the name."""

    a: list[str] = Field(alias="A", default_factory=list)
    aaaa: list[str] = Field(alias="AAAA", default_factory=list)
    mx: list[str] = Field(alias="MX", default_factory=list)
    networks: dict[str, Network] = Field(
        description="The network of each address, by address.", default_factory=dict
    )


class Whois(Section):
    """The registration of the domain, or of the domain above a hostname."""

    registrar: str | None = None
    created: str | None = None
    updated: str | None = None
    expires: str | None = None
    status: list[str] = Field(default_factory=list)
    nameservers: list[str] = Field(default_factory=list)
    registered_domain: str | None = Field(
        description="The domain the record is about, when a hostname was looked up.",
        default=None,
    )


class Ssl(Section):
    """The certificate the name serves."""

    issuer: str | None = None
    subject: str | None = None
    valid_from: str | None = None
    valid_to: str | None = None


class Subdomains(Section):
    """The names found under the domain."""

    count: int | None = Field(description="How many names were found.", default=None)


class Spf(BaseModel):
    """The SPF record."""

    present: bool | None = None


class Dmarc(BaseModel):
    """The DMARC policy, the domain's own or the one a hostname inherits."""

    present: bool | None = None
    policy: str | None = None
    inherited_from: str | None = None


class EmailSecurity(Section):
    """The email authentication of the domain."""

    spf: Spf | None = None
    dmarc: Dmarc | None = None


class DomainAnswer(BaseModel):
    """The answer of `GET /lookup/{domain}`."""

    domain: str = Field(description="The name looked up.")
    registered: bool | None = Field(
        description="`false` for a domain nobody registered, `null` for a hostname.",
        default=None,
    )
    report_url: str | None = Field(
        description="The web page with the same answer.", default=None
    )
    dns: Dns = Field(default_factory=Dns)
    whois: Whois = Field(default_factory=Whois)
    ssl: Ssl = Field(default_factory=Ssl)
    subdomains: Subdomains = Field(default_factory=Subdomains)
    email_security: EmailSecurity = Field(default_factory=EmailSecurity)
