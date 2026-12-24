"""Configuration of the IP2Location.io enrichment connector.

The values come from environment variables or from `config.yml` (see
`config.yml.sample`) and are validated when the connector starts.
"""

from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every `INTERNAL_ENRICHMENT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="bdcc9622-37c9-4ca5-8861-002ecafe37fd",
    )
    name: str = Field(
        description="The name of the connector.",
        default="IP2Location.io",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    auto: bool = Field(
        description=(
            "Enrich new IP addresses automatically. Every lookup counts against the "
            "IP2Location.io plan quota, so this is off by default."
        ),
        default=False,
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Entities marked with a higher TLP are skipped and never sent to IP2Location.io."
        ),
        default=TLPLevel.AMBER,
    )


class IP2LocationConfig(BaseConfigModel):
    """Options specific to the IP2Location.io connector."""

    api_base_url: HttpUrl = Field(
        description="IP2Location.io API base URL.",
        default=HttpUrl("https://api.ip2location.io"),
    )
    api_key: SecretStr = Field(
        description=(
            "IP2Location.io API key, sent in the `Authorization` header. "
            "A Free plan key works; paid plans return more fields."
        ),
    )
    tlp_level: Literal["clear", "white", "green", "amber", "amber+strict", "red"] = (
        Field(
            description=(
                "TLP marking applied to the relationships and the note the connector "
                "creates. Shared entities (countries, cities, autonomous systems, "
                "organizations) are never marked."
            ),
            default="clear",
        )
    )
    create_labels: bool = Field(
        description=(
            "Add labels to the IP address for the proxy, VPN, Tor, hosting and threat "
            "flags returned by the API (the flags returned depend on the plan)."
        ),
        default=True,
    )
    create_note: bool = Field(
        description=(
            "Attach a note to the IP address with the other details returned by the "
            "API (region, time zone, usage type, proxy details, fraud score)."
        ),
        default=True,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    ip2location: IP2LocationConfig = Field(default_factory=IP2LocationConfig)
