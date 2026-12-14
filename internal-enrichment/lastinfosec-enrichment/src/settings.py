"""OpenCTI LastInfoSec Enrichment connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class LastInfoSecEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Defaults of the `connector` section for the LastInfoSec Enrichment connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="c3d02f31-3974-4a75-8ff6-487ce6cf1c75",
    )
    name: str = Field(
        description="The name of the connector.",
        default="LastInfoSec Enrichment",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, e.g. 'StixFile,Domain-Name,Hostname,Url'.",
        default=["StixFile", "Domain-Name", "Hostname", "Url"],
    )


class LastInfoSecConfig(BaseConfigModel):
    """Settings specific to the LastInfoSec Enrichment connector."""

    api_key_cti: SecretStr = Field(
        description="The LastInfoSec (Gatewatcher) CTI API key.",
    )


class ProxyConfig(BaseConfigModel):
    """Optional proxies used for the requests sent to the LastInfoSec API."""

    http: str | None = Field(
        description="The proxy to use for HTTP requests to the LastInfoSec API.",
        default=None,
    )
    https: str | None = Field(
        description="The proxy to use for HTTPS requests to the LastInfoSec API.",
        default=None,
    )


class LegacyConfig(BaseConfigModel):
    """Legacy `CONFIG_*` variables, kept for backward compatibility."""

    lis_apikey_cti: SecretStr | None = DeprecatedField(
        deprecated="Use 'LASTINFOSEC_API_KEY_CTI' in the 'lastinfosec' section instead.",
        new_namespace="lastinfosec",
        new_namespaced_var="api_key_cti",
        description="The LastInfoSec (Gatewatcher) CTI API key.",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """Settings of the LastInfoSec Enrichment connector."""

    connector: LastInfoSecEnrichmentConnectorConfig = Field(
        default_factory=LastInfoSecEnrichmentConnectorConfig
    )
    lastinfosec: LastInfoSecConfig = Field(default_factory=LastInfoSecConfig)
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    config: LegacyConfig = Field(default_factory=LegacyConfig)
