from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, SecretStr, field_validator

VMRAY_ANALYZER_DEFAULT_TLPS = [
    "TLP:CLEAR",
    "TLP:WHITE",
    "TLP:GREEN",
    "TLP:AMBER",
    "TLP:RED",
]


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="6aa5275f-e1dc-4e9e-9a32-de603e192bcd",
    )
    name: str = Field(
        description="The name of the connector.",
        default="VMRay Analyzer",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, only `Artifact` is supported.",
        default=["Artifact"],
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the artifacts the connector is allowed to submit. "
            "Artifacts marked with a higher TLP are skipped and never sent to VMRay."
        ),
        default=TLPLevel.AMBER,
    )


class VmrayAnalyzerConfig(BaseConfigModel):
    server: str = Field(
        description="VMRay Analyzer server URL (e.g. `https://eu.cloud.vmray.com` or your on-premise server).",
        default="https://us.cloud.vmray.com",
    )
    api_key: SecretStr = Field(
        description="VMRay Analyzer API key.",
    )
    shareable: bool = Field(
        description="Whether the submitted samples can be shared with the public / VirusTotal.",
        default=False,
    )
    reanalyze: bool = Field(
        description="Whether to reanalyze a sample when analyses already exist for it.",
        default=True,
    )
    default_color: str = Field(
        description="Color of the default `dynamic` label.",
        default="#54483b",
    )
    classifications_color: str = Field(
        description="Color of the classification labels.",
        default="#54483b",
    )
    threat_names_color: str = Field(
        description="Color of the threat name labels.",
        default="#0059f7",
    )
    default_tlp: str = Field(
        description=(
            "TLP marking applied to the created STIX objects, one of "
            "TLP:CLEAR, TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:RED."
        ),
        default="TLP:CLEAR",
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Maximum TLP level of the artifacts to submit.",
    )

    @field_validator("default_tlp")
    @classmethod
    def _validate_default_tlp(cls, value: str) -> str:
        """Accept the marking in any case, with or without prefix, refuse an unknown one."""
        marking = value.strip().upper()
        if marking and not marking.startswith("TLP:"):
            marking = f"TLP:{marking}"
        if marking not in VMRAY_ANALYZER_DEFAULT_TLPS:
            raise ValueError(
                "VMRAY_ANALYZER_DEFAULT_TLP must be one of "
                f"{', '.join(VMRAY_ANALYZER_DEFAULT_TLPS)}"
            )
        return marking


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    vmray_analyzer: VmrayAnalyzerConfig = Field(default_factory=VmrayAnalyzerConfig)
