"""Connector configuration models.

The options are read from environment variables or from `config.yml` (see
`config.yml.sample`). Pydantic validates them when the connector starts.
"""

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every `INTERNAL_ENRICHMENT` connector, with SiberKapan defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="017b9b6b-273c-41eb-89a6-c0bc5acddd2d",
    )
    name: str = Field(
        description="The name of the connector.",
        default="SiberKapan",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["IPv4-Addr", "Domain-Name", "Hostname", "Url"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "Entities marked with a higher TLP are skipped and never sent to SiberKapan.",
        default=TLPLevel.GREEN,
    )


class SiberkapanConfig(BaseConfigModel):
    """Options specific to the SiberKapan connector."""

    api_base_url: HttpUrl = Field(
        description="SiberKapan API base URL. The public API needs no API key.",
        default=HttpUrl("https://siberkapan.org"),
    )
    create_autonomous_system: bool = Field(
        description="Whether to create the autonomous system of a listed IP address, "
        "with a `belongs-to` relationship from the IP address.",
        default=True,
    )
    create_parent_domain: bool = Field(
        description="Whether to create the listed parent domain when a domain, hostname or URL "
        "only matches a SiberKapan record through a parent domain, with a `related-to` "
        "relationship from the enriched entity.",
        default=True,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    siberkapan: SiberkapanConfig = Field(default_factory=SiberkapanConfig)
