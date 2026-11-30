"""Connector configuration models.

    - `InternalEnrichmentConnectorConfig`: the options common to every `INTERNAL_ENRICHMENT` connector, with this
      connector's defaults.
    - `BreachSpiderConfig`: the options of the BreachSpider API.

Values are read from environment variables or `config.yml` (see `config.yml.sample`) and validated at start-up.
"""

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
        default="55a83dcb-b8ea-46d2-8149-e1b8f276bed9",
    )
    name: str = Field(
        description="The name of the connector.",
        default="BreachSpider",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["Software"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "Entities marked with a higher TLP are skipped and never sent to BreachSpider.",
        default=TLPLevel.GREEN,
    )


class BreachSpiderConfig(BaseConfigModel):
    """Options of the BreachSpider API."""

    api_base_url: HttpUrl = Field(
        description="BreachSpider API base URL.",
        default=HttpUrl("https://breachspider.com"),
    )
    api_key: SecretStr = Field(
        description="BreachSpider API key (https://breachspider.com/developers), sent as a Bearer token."
    )
    include_unconfirmed: bool = Field(
        description="Also link CVEs that BreachSpider lists for the product but could not confirm for this exact "
        "version (possibly affected, product-wide, needs review). Their relationship says so.",
        default=False,
    )
    max_cves: int = Field(
        description="The most CVEs read for one software (highest priority first).",
        default=250,
        ge=1,
        le=1000,
    )
    create_review_note: bool = Field(
        description="Add a note to the software when BreachSpider could not resolve it or marks the result as "
        "needing review, so an incomplete check is never read as 'no vulnerabilities'.",
        default=True,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    breachspider: BreachSpiderConfig = Field(default_factory=BreachSpiderConfig)
