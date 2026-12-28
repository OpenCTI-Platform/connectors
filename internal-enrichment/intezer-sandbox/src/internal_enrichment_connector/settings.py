"""OpenCTI Intezer Sandbox connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class IntezerSandboxConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Defaults of the `connector` section for the Intezer Sandbox connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="ed70b974-ca8e-48f9-8e4b-0af764296711",
    )
    name: str = Field(
        description="The name of the connector.",
        default="IntezerSandbox",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Artifact"],
    )


class IntezerSandboxConfig(BaseConfigModel):
    """Settings specific to the Intezer Sandbox connector."""

    api_key: SecretStr = Field(
        description="The Intezer Analyze API key (see https://analyze.intezer.com/account-details).",
    )
    family_color: str = Field(
        description="The color of the malware family label.",
        default="#0059f7",
    )
    malicious_color: str = Field(
        description="The color of the `malicious` verdict label.",
        default="#d90e18",
    )
    trusted_color: str = Field(
        description="The color of the `trusted` verdict label.",
        default="#06c93a",
    )
    unknown_color: str = Field(
        description="The color of the `unknown` verdict label.",
        default="#ffff00",
    )
    suspicious_color: str = Field(
        description="The color of the `suspicious` verdict label.",
        default="#f79e00",
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="The maximal TLP of the artifacts to submit to Intezer.",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """Settings of the Intezer Sandbox connector."""

    connector: IntezerSandboxConnectorConfig = Field(
        default_factory=IntezerSandboxConnectorConfig
    )
    intezer_sandbox: IntezerSandboxConfig = Field(default_factory=IntezerSandboxConfig)
