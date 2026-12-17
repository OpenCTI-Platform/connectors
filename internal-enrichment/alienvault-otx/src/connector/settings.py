from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """
    Override the `BaseInternalEnrichmentConnectorConfig` to add parameters and/or defaults
    to the configuration for connectors of type `INTERNAL_ENRICHMENT`.
    """

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="0781c790-5d76-4539-b3b5-d8e6e74bc9a2",
    )
    name: str = Field(
        description="The name of the connector.",
        default="AlienVault OTX",
    )
    scope: ListFromString = Field(
        description="The scope of the connector: the entity types it enriches.",
        default=["IPv4-Addr"],
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Entities marked with a higher TLP are skipped and never sent to AlienVault OTX."
        ),
        default=TLPLevel.AMBER,
    )


class AlienvaultOtxConfig(BaseConfigModel):
    """
    Define parameters and/or defaults for the configuration specific to the AlienVault OTX enrichment connector.
    """

    api_key: SecretStr = Field(
        description="API key of the AlienVault OTX account used to query the OTX DirectConnect API.",
    )
    api_base_url: HttpUrl = Field(
        description="Base URL of the AlienVault OTX API.",
        default=HttpUrl("https://otx.alienvault.com"),
    )
    import_pulses_as_reports: bool = Field(
        description=(
            "Import each recent OTX pulse that contains the indicator as a report "
            "(with its targeted countries), instead of linking the indicator to the "
            "targeted countries with related-to relationships."
        ),
        default=False,
    )
    pulse_max_age: timedelta = Field(
        description=(
            "ISO-8601 duration (for example 'P365D'), compared with the modified date "
            "of the pulses. Pulses older than this are ignored. Must be positive."
        ),
        default=timedelta(days=365),
        gt=timedelta(0),
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """
    Override `BaseInternalEnrichmentConnectorSettings` to include `InternalEnrichmentConnectorConfig` and `AlienvaultOtxConfig`.
    """

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    alienvault_otx: AlienvaultOtxConfig = Field(default_factory=AlienvaultOtxConfig)
