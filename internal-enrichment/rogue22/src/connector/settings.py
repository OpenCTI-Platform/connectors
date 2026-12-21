"""Connector configuration.

Two groups of options:

    - `InternalEnrichmentConnectorConfig`: the options common to every
      `INTERNAL_ENRICHMENT` connector, with this connector's defaults.
    - `Rogue22Config`: the options specific to Rogue22 (API URL and key, and
      which objects to create).

Values come from environment variables or `config.yml`. Pydantic validates
them at start-up.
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
    """Options common to every `INTERNAL_ENRICHMENT` connector."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="67698f3b-2839-4339-b641-2dbd23e79fb2",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Rogue22",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "Entities marked with a higher TLP are skipped and their address is never sent to Rogue22. "
        "Defaults to amber+strict because Rogue22's own data is marked amber+strict: with a lower "
        "limit, an address that Rogue22 already enriched (or imported) could not be enriched again.",
        default=TLPLevel.AMBER_STRICT,
    )


class Rogue22Config(BaseConfigModel):
    """Options specific to the Rogue22 connector."""

    api_base_url: HttpUrl = Field(
        description="Rogue22 API base URL.",
        default=HttpUrl("https://api.rogue22.net/v1"),
    )
    api_key: SecretStr = Field(
        description="Rogue22 API key (create one on https://rogue22.com/account)."
    )
    indicator_ttl_hours: int = Field(
        description="How long, in hours, the indicator created for a listed address is valid "
        "(OpenCTI decay rules can shorten or replace it).",
        default=48,
        ge=1,
        le=720,
    )
    create_autonomous_system: bool = Field(
        description="Create the autonomous system (network operator) of the address, "
        "with a `belongs-to` relationship from the address.",
        default=True,
    )
    create_country: bool = Field(
        description="Create the country of the address, with a `located-at` relationship.",
        default=True,
    )
    create_attack_pattern: bool = Field(
        description="Link the indicator to the MITRE ATT&CK technique T1110 (Brute Force) "
        "with an `indicates` relationship.",
        default=True,
    )
    create_note: bool = Field(
        description="Add a note summarising the evidence: attempts, sensors, first and last "
        "seen, public lists and regions.",
        default=True,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    rogue22: Rogue22Config = Field(default_factory=Rogue22Config)
