"""Pydantic settings for the SophosLabs Intelix connector (INTERNAL_ENRICHMENT)."""

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, HttpUrl, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every `INTERNAL_ENRICHMENT` connector, with this connector's defaults."""

    id: str = Field(
        default="3b8f6c2e-5d1a-4f7b-9c0e-2a6d8e4f1b37",
        description="A UUID v4 to identify the connector in OpenCTI.",
    )
    name: str = Field(
        default="SophosLabs Intelix Lookup",
        description="The name of the connector.",
    )
    scope: ListFromString = Field(
        default=["IPv4-Addr", "Url", "Domain-Name", "StixFile", "Artifact"],
        description="The observable types the connector enriches.",
    )


class IntelixConfig(BaseConfigModel):
    """Options specific to SophosLabs Intelix."""

    client_id: str = Field(
        description="SophosLabs Intelix client ID (OAuth2 client credentials).",
    )
    client_secret: SecretStr = Field(
        description="SophosLabs Intelix client secret (OAuth2 client credentials).",
    )
    region_uri: HttpUrl = Field(
        default=HttpUrl("https://us.api.labs.sophos.com"),
        description="SophosLabs Intelix regional API base URL (e.g. 'https://us.api.labs.sophos.com' or 'https://de.api.labs.sophos.com').",
    )
    intelix_client_id: str | None = DeprecatedField(
        deprecated="Use 'client_id' in the 'intelix' section instead.",
        new_namespaced_var="client_id",
        description="SophosLabs Intelix client ID (deprecated config.yml key).",
    )
    intelix_client_secret: SecretStr | None = DeprecatedField(
        deprecated="Use 'client_secret' in the 'intelix' section instead.",
        new_namespaced_var="client_secret",
        description="SophosLabs Intelix client secret (deprecated config.yml key).",
    )
    intelix_region_uri: HttpUrl | None = DeprecatedField(
        deprecated="Use 'region_uri' in the 'intelix' section instead.",
        new_namespaced_var="region_uri",
        description="SophosLabs Intelix regional API base URL (deprecated config.yml key).",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    intelix: IntelixConfig = Field(default_factory=IntelixConfig)
