import warnings

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    DeprecatedField,
)
from connectors_sdk.settings.annotated_types import ListFromString
from pydantic import Field, HttpUrl, SecretStr, field_validator


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """
    Override the `BaseInternalEnrichmentConnectorConfig` to add parameters and/or defaults
    to the configuration for connectors of type `INTERNAL_ENRICHMENT`.
    """

    id: str = Field(
        description="The UUID of the connector.",
        default="9955194d-d000-4507-bc9d-19f851c20de9",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Silent Push - Enrichment",
    )
    scope: ListFromString = Field(
        description="The scope of the connector",
        default=[
            "Indicator",
            "IPv4-Addr",
            "IPv6-Addr",
            "Domain-Name",
            "Hostname",
            "URL",
        ],
    )


LEGACY_API_BASE_URL = "https://app.silentpush.com/api/v2/"
DEFAULT_API_BASE_URL = "https://api.silentpush.com/api/v1/"
SP_DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S"


class SilentpushConfig(BaseConfigModel):
    """
    Define parameters and/or defaults for the configuration specific to the `SilentpushConnector`.
    """

    api_base_url: HttpUrl = Field(
        description="External API base URL.",
        default=DEFAULT_API_BASE_URL,
    )
    api_key: SecretStr = Field(description="API key for authentication.")
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Max TLP level of the entities to enrich.",
    )

    @field_validator("api_base_url", mode="before")
    @classmethod
    def migrate_legacy_api_base_url(cls, value):
        """Replace the former default v2 URL, still saved in existing deployments."""
        if str(value).strip().rstrip("/") == LEGACY_API_BASE_URL.rstrip("/"):
            warnings.warn(
                f"SILENTPUSH_API_BASE_URL points to the old v2 API ({LEGACY_API_BASE_URL}), "
                f"using {DEFAULT_API_BASE_URL} instead.",
                UserWarning,
                stacklevel=2,
            )
            return DEFAULT_API_BASE_URL
        return value

    verify_cert: bool = Field(
        description="Whether to verify SSL certificates when connecting to the API.",
        default=True,
    )


class ConnectorSettings(BaseConnectorSettings):
    """
    Override `BaseConnectorSettings` to include `InternalEnrichmentConnectorConfig` and `SilentpushConfig`.
    """

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    silentpush: SilentpushConfig = Field(default_factory=SilentpushConfig)
