from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, HttpUrl, PositiveInt, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """
    Override the `BaseInternalEnrichmentConnectorConfig` to add default values
    for the CAPEv2 Sandbox connector.
    """

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="de322616-1963-4d36-b529-95b814d7865d",
    )
    name: str = Field(
        description="The name of the connector.",
        default="CAPEv2 Sandbox",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["StixFile", "Artifact"],
    )


class CapeSandboxConfig(BaseConfigModel):
    """
    Define parameters and/or defaults for the configuration specific to the
    `CapeSandboxConnector`.
    """

    url: HttpUrl = Field(
        description="Base URL of the CAPEv2 API (e.g. `https://cape.example.com/apiv2`).",
    )
    token: SecretStr | None = Field(
        description="API token used to authenticate to CAPEv2 (only if token authentication is enabled on CAPEv2).",
        default=None,
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="The maximal TLP of the observable being enriched.",
    )
    route: str = Field(
        description="Network routing for the analysis (e.g. `none`, `internet`, `tor`, `vpn0`).",
        default="tor",
    )
    timeout: PositiveInt = Field(
        description="Maximum amount of seconds to run the analysis for.",
        default=300,
    )
    enforce_timeout: bool = Field(
        description="Enforce the analysis to run for the full timeout period.",
        default=False,
    )
    priority: int = Field(
        description="Priority of the submitted samples, from 1 to 3 (3 is the highest).",
        default=1,
        ge=1,
        le=3,
    )
    try_extract: bool = Field(
        description="Try to extract configs statically, without a VM, before the dynamic analysis.",
        default=False,
    )
    options: str = Field(
        description="Comma-separated options passed to the analysis package.",
        default="procmemdump=1,import_reconstruction=1,fake-rdtsc=1",
    )
    less_noise: bool = Field(
        description="Only upload the Artifacts associated with YARA rule matches.",
        default=True,
    )
    cooldown_time: int = Field(
        description="Amount of seconds to wait between retries of the CAPEv2 API.",
        default=20,
        ge=0,
    )
    max_retries: PositiveInt = Field(
        description="Maximum number of retries of the CAPEv2 API before failing.",
        default=10,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """
    Override `BaseInternalEnrichmentConnectorSettings` to include `CapeSandboxConfig`.
    """

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    cape_sandbox: CapeSandboxConfig = Field(default_factory=CapeSandboxConfig)
