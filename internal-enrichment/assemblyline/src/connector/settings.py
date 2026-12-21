from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, HttpUrl, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """
    Override the `BaseInternalEnrichmentConnectorConfig` to add parameters and/or defaults
    to the configuration for connectors of type `INTERNAL_ENRICHMENT`.
    """

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="c1d327f4-ce1e-4994-bc4c-3b2e6fd238ba",
    )
    name: str = Field(
        description="The name of the connector.",
        default="AssemblyLine",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Artifact", "StixFile"],
    )


class AssemblyLineConfig(BaseConfigModel):
    """
    Define parameters and/or defaults for the configuration specific to the `AssemblyLineConnector`.
    """

    url: HttpUrl = Field(
        description="Base URL of the AssemblyLine 4 instance.",
    )
    user: str = Field(
        description="AssemblyLine user name owning the API key.",
    )
    apikey: SecretStr = Field(
        description="AssemblyLine API key.",
    )
    verify_ssl: bool = Field(
        description="Verify the AssemblyLine TLS certificate (set to false for self-signed certificates).",
        default=True,
    )
    submission_profile: Literal["static", "dynamic", "static_with_dynamic"] = Field(
        description="AssemblyLine submission profile used for every submission.",
        default="static_with_dynamic",
    )
    classification: str = Field(
        description="AssemblyLine classification marker attached to every submission.",
        default="TLP:C",
    )
    timeout: int = Field(
        description="Maximum wait time for an AssemblyLine analysis, in seconds.",
        default=600,
        ge=1,
    )
    force_resubmit: bool = Field(
        description="Force a new analysis even if the file was already analyzed.",
        default=False,
    )
    max_file_size_mb: float = Field(
        description="Skip files larger than this size, in MB.",
        default=1,
        ge=0,
    )
    include_suspicious: bool = Field(
        description="Include suspicious IOCs (not only malicious ones).",
        default=False,
    )
    create_attack_patterns: bool = Field(
        description="Create MITRE ATT&CK Attack Patterns observed during the analysis.",
        default=True,
    )
    create_malware_analysis: bool = Field(
        description="Create a Malware-Analysis SDO for each analysis.",
        default=True,
    )
    create_observables: bool = Field(
        description="Create observables from the extracted indicators.",
        default=True,
    )
    sequential_mode: bool = Field(
        description=(
            "Wait for AssemblyLine to be idle before submitting "
            "(bounded by `ASSEMBLYLINE_TIMEOUT`)."
        ),
        default=True,
    )
    poll_interval: int = Field(
        description="Seconds between checks when AssemblyLine is busy (sequential mode).",
        default=30,
        ge=1,
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Observables marked above this TLP level are skipped.",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """
    Override `BaseInternalEnrichmentConnectorSettings` to include `InternalEnrichmentConnectorConfig`
    and `AssemblyLineConfig`.
    """

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    assemblyline: AssemblyLineConfig = Field(default_factory=AssemblyLineConfig)
