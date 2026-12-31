"""Connector configuration, read from environment variables or `config.yml`."""

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, NonNegativeInt, PositiveInt, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every `INTERNAL_ENRICHMENT` connector."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="04d4b57c-e19a-4c0e-b64a-f532d33b07b9",
    )
    name: str = Field(
        description="The name of the connector.",
        default="NIST NVD Software",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["Software"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "Entities marked with a higher TLP are skipped and never sent to the external source.",
        default=TLPLevel.GREEN,
    )


class NvdSoftwareConfig(BaseConfigModel):
    """Options specific to this connector."""

    api_base_url: HttpUrl = Field(
        description="The base URL of the NVD API.",
        default=HttpUrl("https://services.nvd.nist.gov/rest/json"),
    )
    api_key: SecretStr | None = Field(
        description="The key of the NVD API. Optional, but strongly recommended: without key, "
        "the connector waits 6 seconds between two requests instead of 1. Free, on request at "
        "https://nvd.nist.gov/developers/request-an-api-key",
        default=None,
    )
    modified_within_days: int = Field(
        description="Only import the vulnerabilities published or modified in NVD during the "
        "last X days (120 at most, a limit of NVD). Older vulnerabilities are not imported, even "
        "for a software that was never enriched. Set 0 to import all the vulnerabilities, "
        "which is recommended for the first enrichment.",
        default=30,
        ge=0,
        le=120,
    )
    max_products: PositiveInt = Field(
        description="The maximum number of NVD products to search when the name of the software "
        "matches a family of products, such as `Microsoft SharePoint`.",
        default=15,
    )
    max_vulnerabilities: PositiveInt = Field(
        description="The maximum number of vulnerabilities to import per software. Above it, "
        "the known exploited ones are kept first, then the highest CVSS scores.",
        default=2000,
    )
    max_references: NonNegativeInt = Field(
        description="The maximum number of external references per vulnerability, in addition to "
        "the NVD and CISA KEV ones. Only the most useful ones are kept: vendor advisories, "
        "then patches, mitigations, exploits and government resources.",
        default=5,
    )
    include_unbounded_matches: bool = Field(
        description="When the version of the software is known, whether to also import the "
        "vulnerabilities for which NVD declares all the versions affected. They are often "
        "old vulnerabilities whose affected versions were never detailed.",
        default=True,
    )
    create_courses_of_action: bool = Field(
        description="Whether to create a course of action with the action required by CISA, "
        "for each known exploited vulnerability.",
        default=True,
    )
    create_note: bool = Field(
        description="Whether to add a note to the software, with a summary of the enrichment. "
        "A new note is added each time the result changes. When only the recent "
        "vulnerabilities are imported, this is each day of enrichment, as the note gives the "
        "dates searched.",
        default=False,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    nvd_software: NvdSoftwareConfig = Field(default_factory=NvdSoftwareConfig)
