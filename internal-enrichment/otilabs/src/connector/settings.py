"""Configuration of the OTI Labs enrichment connector.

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
        default="f41fc5bf-b270-4891-9da8-88b063d3efde",
    )
    name: str = Field(
        description="The name of the connector.",
        default="OTI Labs",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["Domain-Name", "Hostname"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "Entities marked with a higher TLP are skipped and never sent to OTI Labs.",
        default=TLPLevel.GREEN,
    )


class OTILabsConfig(BaseConfigModel):
    """The options specific to OTI Labs."""

    api_base_url: HttpUrl = Field(
        description="OTI Labs API base URL.",
        default=HttpUrl("https://oti-labs.com"),
    )
    api_key: SecretStr = Field(
        description=(
            "OTI Labs API key. A free key needs an email address and gives 1,000 "
            "lookups a month (https://oti-labs.com/free-api-key)."
        ),
    )
    tlp_level: Literal["clear", "white", "green", "amber", "amber+strict", "red"] = (
        Field(
            description=(
                "TLP marking applied to the relationships and the note the connector "
                "creates. The IP addresses and autonomous systems, which other "
                "sources share, carry no marking."
            ),
            default="clear",
        )
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    otilabs: OTILabsConfig = Field(default_factory=OTILabsConfig)
