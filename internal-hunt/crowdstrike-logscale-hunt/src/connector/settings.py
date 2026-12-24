"""Connector configuration models.

The values are read from environment variables or from `config.yml` (see
`config.yml.sample`). Pydantic validates them when the connector starts: an
invalid value stops the connector with a clear error, before it handles any
hunt.
"""

import re
from typing import Literal, Self

from connectors_sdk import (
    BaseInternalHuntConnectorConfig,
    BaseInternalHuntConnectorSettings,
    BaseInternalHuntPlatformConfig,
    ListFromString,
)
from pydantic import Field, HttpUrl, SecretStr, model_validator

FIELD_NAME = re.compile(r"[#@]?[A-Za-z0-9_][A-Za-z0-9_.\[\]-]*")
KINDS = ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256")
RULES = ("sigma", "logscale")


class InternalHuntConnectorConfig(BaseInternalHuntConnectorConfig):
    """Options common to every `INTERNAL_HUNT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="3f0c7a52-6d1e-4b8f-9a34-c5e2d7b81f06",
    )
    name: str = Field(
        description="The name of the source, as analysts see it when they launch a hunt.",
        default="CrowdStrike LogScale",
    )
    scope: ListFromString = Field(
        description="What the connector searches: ipv4, ipv6, domain, url, md5, sha1, sha256, sigma, logscale. "
        "The Falcon sensor records no URL and no SHA-1: add `url` and `sha1` only if you also ingest "
        "logs that hold them, else they would be reported as not seen.",
        default=["ipv4", "ipv6", "domain", "md5", "sha256", "sigma", "logscale"],
    )


class CrowdstrikeLogscaleHuntConfig(BaseInternalHuntPlatformConfig):
    """Options of the Falcon Next-Gen SIEM tenant or LogScale cluster the connector searches."""

    deployment: Literal["falcon", "logscale"] = Field(
        description="`falcon` for Falcon Next-Gen SIEM, through the CrowdStrike API. "
        "`logscale` for a LogScale cluster, self-hosted or cloud.",
        default="falcon",
    )
    base_url: HttpUrl = Field(
        description="URL of the CrowdStrike API of your cloud, e.g. https://api.us-2.crowdstrike.com, "
        "or of the LogScale cluster.",
    )
    client_id: str | None = Field(
        description="Client ID of the CrowdStrike API (deployment `falcon`).",
        default=None,
    )
    client_secret: SecretStr | None = Field(
        description="Client secret of the CrowdStrike API (deployment `falcon`).",
        default=None,
    )
    api_token: SecretStr | None = Field(
        description="API token of the LogScale cluster (deployment `logscale`).",
        default=None,
    )
    repository: str = Field(
        description="The repository or view to search. On Falcon, `search-all` holds the sensor events and "
        "the third-party logs.",
        default="search-all",
        min_length=1,
    )
    verify_ssl: bool = Field(description="Verify the TLS certificate.", default=True)
    sigma_pipeline: Literal["crowdstrike_falcon", "crowdstrike_fdr", "none"] = Field(
        description="The default pySigma pipeline: `crowdstrike_falcon` for the events of the Falcon sensor, "
        "`crowdstrike_fdr` for Falcon Data Replicator, `none` to use only your own mapping.",
        default="crowdstrike_falcon",
    )
    host_fields: ListFromString = Field(
        description="The fields holding the host of an event, the first one present is used.",
        default=["ComputerName", "host.name", "host.hostname"],
        min_length=1,
    )
    ipv4_fields: ListFromString = Field(
        description="The fields searched for an IPv4 address.",
        default=["RemoteAddressIP4", "source.ip", "destination.ip"],
    )
    ipv6_fields: ListFromString = Field(
        description="The fields searched for an IPv6 address.",
        default=["RemoteAddressIP6", "source.ip", "destination.ip"],
    )
    domain_fields: ListFromString = Field(
        description="The fields searched for a domain name.",
        default=["DomainName", "dns.question.name", "destination.domain", "url.domain"],
    )
    url_fields: ListFromString = Field(
        description="The fields searched for a URL.",
        default=["url.full", "url.original"],
    )
    md5_fields: ListFromString = Field(
        description="The fields searched for an MD5 hash.",
        default=["MD5HashData", "file.hash.md5", "process.hash.md5"],
    )
    sha1_fields: ListFromString = Field(
        description="The fields searched for a SHA-1 hash.",
        default=["file.hash.sha1", "process.hash.sha1"],
    )
    sha256_fields: ListFromString = Field(
        description="The fields searched for a SHA-256 hash.",
        default=["SHA256HashData", "file.hash.sha256", "process.hash.sha256"],
    )

    @model_validator(mode="after")
    def _check(self) -> Self:
        """Require the credentials of the deployment, and field names that fit in a query."""
        needed = {
            "falcon": {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
            "logscale": {"api_token": self.api_token},
        }[self.deployment]
        for name, value in needed.items():
            text = value.get_secret_value() if isinstance(value, SecretStr) else value
            if not (text or "").strip():
                raise ValueError(
                    f"{name} is required when deployment is '{self.deployment}'"
                )
        for name in (*(f"{kind}_fields" for kind in KINDS), "host_fields"):
            for field in getattr(self, name):
                if not FIELD_NAME.fullmatch(field):
                    raise ValueError(f"{name}: '{field}' is not a valid field name")
        return self

    def fields_of(self, kind: str) -> list[str]:
        """The fields searched for a kind of value: none for a kind the connector does not know."""
        return list(getattr(self, f"{kind}_fields")) if kind in KINDS else []


class ConnectorSettings(BaseInternalHuntConnectorSettings):
    """All the connector options: OpenCTI, connector and LogScale."""

    connector: InternalHuntConnectorConfig = Field(
        default_factory=InternalHuntConnectorConfig,  # type: ignore[arg-type]
        description="Connector configurations.",
    )
    crowdstrike_logscale_hunt: CrowdstrikeLogscaleHuntConfig = Field(
        default_factory=CrowdstrikeLogscaleHuntConfig,  # type: ignore[arg-type]
        description="Falcon Next-Gen SIEM or LogScale configurations.",
    )

    @model_validator(mode="after")
    def _check_scope(self) -> Self:
        """Refuse a scope entry the connector cannot search: OpenCTI would send it for nothing."""
        for entry in self.connector.scope:
            if entry not in (*KINDS, *RULES):
                raise ValueError(
                    f"connector.scope: '{entry}' is unknown, use {', '.join((*KINDS, *RULES))}"
                )
            if entry in KINDS and not self.crowdstrike_logscale_hunt.fields_of(entry):
                raise ValueError(
                    f"connector.scope: '{entry}' needs at least one field in {entry}_fields"
                )
        return self
