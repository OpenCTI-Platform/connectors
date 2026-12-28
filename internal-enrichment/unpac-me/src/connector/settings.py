from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    id: str = Field(
        description="The ID of the connector.",
        default="9b2a8e5e-0d0c-4a4e-9f8b-1f6a3c2e7d41",
    )
    name: str = Field(
        description="The name of the connector.",
        default="UnpacMe",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Artifact"],
    )


class UnpacMeConfig(BaseConfigModel):
    api_key: SecretStr = Field(
        description="UnpacMe API key (see https://www.unpac.me/account).",
    )
    user_agent: str = Field(
        description="User agent sent to the UnpacMe API.",
        default="UnpacMe OpenCTI Connector v1.0.0",
    )
    private: bool = Field(
        description="Mark the submitted samples as private (only available to PRO users).",
        default=False,
    )
    less_noise: bool = Field(
        description="Only upload the unpacked samples that matched a malware family.",
        default=False,
    )
    family_color: str = Field(
        description="Color of the labels created for the malware families.",
        default="#0059f7",
    )
    tag_color: str = Field(
        description="Color of all the other labels (e.g. 'extracted').",
        default="#54483b",
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="The maximal TLP of the observable being enriched.",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    unpac_me: UnpacMeConfig = Field(default_factory=UnpacMeConfig)
