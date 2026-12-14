from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """
    Override `BaseInternalEnrichmentConnectorConfig` with Vulners defaults
    for connectors of type `INTERNAL_ENRICHMENT`.
    """

    name: str = Field(
        description="The name of the connector.",
        default="Vulners",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Vulnerability"],
    )


class VulnersConfig(BaseConfigModel):
    """
    Configuration specific to the Vulners enrichment connector.

    Environment variables (handled by connectors-sdk env mapping):
        VULNERS_API_KEY        -> api_key (required)
        VULNERS_API_BASE_URL   -> api_base_url
        VULNERS_MAX_TLP_LEVEL  -> max_tlp_level (deprecated, use CONNECTOR_MAX_TLP)
    """

    api_key: SecretStr = Field(
        description="Vulners API key. Get one at https://vulners.com",
    )
    api_base_url: str = Field(
        description="Vulners API base URL.",
        default="https://vulners.com",
    )
    max_tlp_level: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Maximum TLP level of the entities the connector is allowed to enrich.",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """
    Override `BaseInternalEnrichmentConnectorSettings` to include the internal-enrichment connector
    configuration and the Vulners-specific configuration.
    """

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    vulners: VulnersConfig = Field(default_factory=VulnersConfig)
