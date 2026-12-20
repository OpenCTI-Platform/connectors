from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, SecretStr, field_validator

HOSTIO_MARKINGS = ["TLP:WHITE", "TLP:GREEN", "TLP:AMBER", "TLP:RED"]


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="271aa44a-e34c-4743-a916-ccf6d82554ab",
    )
    name: str = Field(
        description="The name of the connector.",
        default="hostio",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["IPv4-Addr", "Domain-Name", "IPv6-Addr"],
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Entities marked with a higher TLP are skipped and never sent to the external source."
        ),
        default=TLPLevel.WHITE,
    )


class HostioConfig(BaseConfigModel):
    token: SecretStr = Field(
        description="Token for the Host.io or IPinfo API (14 alphanumeric characters).",
    )
    limit: int = Field(
        description=(
            "Limit for returned results, update to match the page limit "
            "of your subscription (5 for the Free subscription)."
        ),
        default=5,
    )
    labels: ListFromString = Field(
        description="Comma-separated list of labels to add to the created notes.",
        default=["hostio"],
    )
    marking_refs: str = Field(
        description=(
            "TLP marking applied to the created objects, "
            "one of TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:RED."
        ),
        default="TLP:WHITE",
    )
    tlp_max: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Maximum TLP level of the observables to enrich.",
    )

    @field_validator("token")
    @classmethod
    def _validate_token(cls, value: SecretStr) -> SecretStr:
        """Refuse a malformed token at startup instead of failing on the first request."""
        token = value.get_secret_value()
        if len(token) != 14 or not token.isalnum():
            raise ValueError("HOSTIO_TOKEN must be a valid Host.io token")
        return value

    @field_validator("marking_refs")
    @classmethod
    def _validate_marking_refs(cls, value: str) -> str:
        """Accept the marking in any case, refuse an unknown one."""
        marking = value.strip().upper()
        if marking not in HOSTIO_MARKINGS:
            raise ValueError(
                f"HOSTIO_MARKING_REFS must be one of {', '.join(HOSTIO_MARKINGS)}"
            )
        return marking


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    hostio: HostioConfig = Field(default_factory=HostioConfig)
