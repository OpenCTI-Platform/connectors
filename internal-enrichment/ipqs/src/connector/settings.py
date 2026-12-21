from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, SecretStr, field_validator

IPQS_DEFAULT_TLPS = [
    "TLP:CLEAR",
    "TLP:WHITE",
    "TLP:GREEN",
    "TLP:AMBER",
    "TLP:AMBER+STRICT",
    "TLP:RED",
]


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="f932fb5c-0d73-4aaf-8886-9703af64ef92",
    )
    name: str = Field(
        description="The name of the connector.",
        default="IPQS Fraud and Risk Scoring",
    )
    scope: ListFromString = Field(
        description=(
            "The scope of the connector. `User-Account` activates the Darkweb-Leak "
            "branch, `Artifact` activates the malware-file-scanner branch."
        ),
        default=[
            "IPv4-Addr",
            "Email-Addr",
            "Phone-Number",
            "Domain-Name",
            "Url",
            "User-Account",
            "Artifact",
        ],
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Entities marked with a higher TLP are skipped and never sent to IPQS "
            "(enforced on every enrichment branch)."
        ),
        default=TLPLevel.AMBER,
    )


class IpqsConfig(BaseConfigModel):
    private_key: SecretStr = Field(
        description="IPQualityScore API key (used for every IPQS API family).",
    )
    base_url: str = Field(
        description="IPQS API base URL.",
        default="https://ipqualityscore.com/api/json",
    )
    ip_add_relationships: bool = Field(
        description="Whether to add ASN relationships when enriching IP addresses.",
        default=False,
    )
    domain_add_relationships: bool = Field(
        description=(
            "Whether to add IP resolution relationships when enriching "
            "domain names and URLs."
        ),
        default=False,
    )
    default_tlp: str = Field(
        description=(
            "TLP marking applied to the STIX objects emitted by the "
            "malware-file-scanner and failure-note branches when the observable "
            "carries no marking, one of TLP:CLEAR, TLP:WHITE, TLP:GREEN, "
            "TLP:AMBER, TLP:AMBER+STRICT, TLP:RED."
        ),
        default="TLP:CLEAR",
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Maximum TLP level of the observables to enrich.",
    )

    @field_validator("default_tlp")
    @classmethod
    def _validate_default_tlp(cls, value: str) -> str:
        """Accept the marking in any case, with or without prefix, refuse an unknown one."""
        marking = value.strip().upper()
        if marking and not marking.startswith("TLP:"):
            marking = f"TLP:{marking}"
        if marking not in IPQS_DEFAULT_TLPS:
            raise ValueError(
                f"IPQS_DEFAULT_TLP must be one of {', '.join(IPQS_DEFAULT_TLPS)}"
            )
        return marking


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    ipqs: IpqsConfig = Field(default_factory=IpqsConfig)
