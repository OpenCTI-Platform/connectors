"""Connector configuration models.

The values are read from environment variables or from `config.yml` (see
`config.yml.sample`). Pydantic validates them when the connector starts: an
invalid value stops the connector with a clear error, before it handles any
hunt.
"""

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalHuntConnectorConfig,
    BaseInternalHuntConnectorSettings,
    ListFromString,
)
from pydantic import Field, HttpUrl, SecretStr


class InternalHuntConnectorConfig(BaseInternalHuntConnectorConfig):
    """Options common to every `INTERNAL_HUNT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="5c4e3b2a-9f1d-4e6b-8a7c-2d1f0e9b8a76",
    )
    name: str = Field(
        description="The name of the source, as analysts see it when they launch a hunt.",
        default="Elastic",
    )
    scope: ListFromString = Field(
        description="The kinds of value the connector searches: ipv4, ipv6, domain, url, md5, sha1, sha256.",
        default=["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"],
    )


class ElasticHuntConfig(BaseConfigModel):
    """Options of the Elasticsearch cluster the connector searches."""

    url: HttpUrl = Field(description="Elasticsearch URL.")
    index: str = Field(
        description="The indices to search, as an Elasticsearch index pattern.",
        default="logs-*",
    )
    api_key: SecretStr | None = Field(
        description="Elasticsearch API key (encoded). Takes precedence over the username and password.",
        default=None,
    )
    username: str | None = Field(description="Elasticsearch username.", default=None)
    password: SecretStr | None = Field(
        description="Elasticsearch password.", default=None
    )
    verify_ssl: bool = Field(
        description="Verify the TLS certificate of Elasticsearch.", default=True
    )
    timeout: int = Field(
        description="Timeout of one search request, in seconds.", default=60
    )
    retention_days: int | None = Field(
        description="How many days of events the indices keep. Hunts over a longer period are flagged: "
        "a value not seen may have been seen before.",
        default=None,
    )
    kibana_url: HttpUrl | None = Field(
        description="Kibana URL, to give analysts a link to the events in Discover.",
        default=None,
    )
    timestamp_field: str = Field(
        description="The field holding the event time.", default="@timestamp"
    )
    host_field: str = Field(
        description="The field holding the host an event comes from.",
        default="host.name",
    )
    max_evidences: int = Field(
        description="How many events to return per value seen, as evidence.",
        default=5,
    )
    ipv4_fields: ListFromString = Field(
        description="The fields searched for an IPv4 address.",
        default=[
            "source.ip",
            "destination.ip",
            "client.ip",
            "server.ip",
            "host.ip",
            "related.ip",
        ],
    )
    ipv6_fields: ListFromString = Field(
        description="The fields searched for an IPv6 address.",
        default=[
            "source.ip",
            "destination.ip",
            "client.ip",
            "server.ip",
            "host.ip",
            "related.ip",
        ],
    )
    domain_fields: ListFromString = Field(
        description="The fields searched for a domain name.",
        default=[
            "dns.question.name",
            "url.domain",
            "destination.domain",
            "server.domain",
            "related.hosts",
        ],
    )
    url_fields: ListFromString = Field(
        description="The fields searched for a URL.",
        default=["url.full", "url.original"],
    )
    md5_fields: ListFromString = Field(
        description="The fields searched for an MD5 hash.",
        default=["file.hash.md5", "process.hash.md5", "related.hash"],
    )
    sha1_fields: ListFromString = Field(
        description="The fields searched for a SHA-1 hash.",
        default=["file.hash.sha1", "process.hash.sha1", "related.hash"],
    )
    sha256_fields: ListFromString = Field(
        description="The fields searched for a SHA-256 hash.",
        default=["file.hash.sha256", "process.hash.sha256", "related.hash"],
    )

    def fields_of(self, kind: str) -> list[str]:
        """The fields searched for a kind of value: none for a kind the connector does not know."""
        return list(getattr(self, f"{kind}_fields", None) or [])


class ConnectorSettings(BaseInternalHuntConnectorSettings):
    """All the connector options: OpenCTI, connector and Elasticsearch."""

    connector: InternalHuntConnectorConfig = Field(
        default_factory=InternalHuntConnectorConfig,  # type: ignore[arg-type]
        description="Connector configurations.",
    )
    elastic_hunt: ElasticHuntConfig = Field(
        default_factory=ElasticHuntConfig,  # type: ignore[arg-type]
        description="Elasticsearch configurations.",
    )
