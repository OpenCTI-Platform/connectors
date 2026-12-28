from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, HttpUrl, SecretStr, field_validator


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="d2d7a7e3-4cb4-4f58-94c2-7bb6d2f8f643",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Modat Enrichment",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["ipv4-addr"],
    )


class ModatConfig(BaseConfigModel):
    api_base_url: HttpUrl = Field(
        description="Modat API base URL.",
        default="https://api.magnify.modat.io",
    )
    api_key: SecretStr = Field(description="Modat API key.")

    @field_validator("api_key")
    @classmethod
    def _api_key_not_empty(cls, value: SecretStr) -> SecretStr:
        """Refuse a blank key at startup instead of failing with a 401 later."""
        if not value.get_secret_value().strip():
            raise ValueError("MODAT_API_KEY must not be empty")
        return value

    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="The maximal TLP of the observable being enriched.",
    )
    default_score: int = Field(
        description="Score to apply on the enriched observable.",
        default=50,
    )
    create_note: bool = Field(
        description="Create a note with raw Modat response summary.",
        default=True,
    )
    include_cves: bool = Field(
        description=(
            "Include CVE data from Modat (top-level and per-service) in the "
            "summary note and create STIX Vulnerability objects. Disabled by "
            "default because Modat-reported CVEs are not validated."
        ),
        default=False,
    )
    max_services_in_summary: int = Field(
        description="Maximum number of services rendered in the summary note.",
        default=25,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    modat: ModatConfig = Field(default_factory=ModatConfig)
