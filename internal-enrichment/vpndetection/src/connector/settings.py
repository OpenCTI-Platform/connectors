"""Configuration of the VPNDetection enrichment connector.

The values are read from environment variables or from `config.yml` (see
`config.yml.sample`), and validated when the connector starts.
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
    """The options common to every `INTERNAL_ENRICHMENT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="0220df24-20d1-4094-b8fe-38d0b6f139ce",
    )
    name: str = Field(
        description="The name of the connector.",
        default="VPNDetection",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "Entities marked with a higher TLP are skipped and never sent to VPNDetection.",
        default=TLPLevel.GREEN,
    )


class VPNDetectionConfig(BaseConfigModel):
    """The options specific to VPNDetection."""

    api_base_url: HttpUrl = Field(
        description="VPNDetection API base URL.",
        default=HttpUrl("https://api.vpndetection.io"),
    )
    api_key: SecretStr | None = Field(
        description=(
            "Optional VPNDetection API key ("
            "https://vpndetection.io/pricing?utm_source=github&utm_medium=referral&utm_campaign=integration-connectors"
            "). The connector works without one, but the VPN flag then goes after "
            "your first lookups: a free key keeps it, and a paid key adds the proxy, "
            "hosting, CDN and bot flags, the providers and the organization (terms: "
            "https://vpndetection.io/terms?utm_source=github&utm_medium=referral&utm_campaign=integration-connectors"
            ", privacy: "
            "https://vpndetection.io/privacy?utm_source=github&utm_medium=referral&utm_campaign=integration-connectors"
            ")."
        ),
        default=None,
    )
    tlp_level: Literal["clear", "white", "green", "amber", "amber+strict", "red"] = (
        Field(
            description=(
                "TLP marking applied to the relationships and the note the connector "
                "creates. The autonomous system, country and provider infrastructure, "
                "which other sources share, carry no marking."
            ),
            default="clear",
        )
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    vpndetection: VPNDetectionConfig = Field(default_factory=VPNDetectionConfig)
