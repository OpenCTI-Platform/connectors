"""Pydantic settings for the isMalicious connector (manager-supported mode)."""

from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class IsMaliciousConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Connector section, with this connector's own defaults."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="848e59be-6d88-400f-a707-2a678c76927f",
    )
    name: str = Field(
        description="The name of the connector.",
        default="isMalicious",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["IPv4-Addr", "IPv6-Addr", "Domain-Name"],
    )
    log_level: Literal["debug", "info", "warn", "warning", "error"] = Field(
        description="The minimum level of logs to display.",
        default="info",
    )


class IsMaliciousConfig(BaseConfigModel):
    """isMalicious API configuration."""

    api_url: str = Field(
        description="The base URL of the isMalicious API.",
        default="https://api.ismalicious.com",
    )
    api_key: SecretStr = Field(
        description=(
            "The X-API-KEY value shown under API credentials on your isMalicious "
            "account page (Base64 of apiKey:apiSecret). Or the API key alone, "
            "with its secret in ISMALICIOUS_API_SECRET."
        ),
    )
    api_secret: SecretStr | None = Field(
        description=(
            "The isMalicious API secret. Only when ISMALICIOUS_API_KEY holds the "
            "API key alone; leave unset when it holds the X-API-KEY value."
        ),
        default=None,
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Maximum TLP level of the observables to enrich.",
    )
    enrich_ipv4: bool = Field(
        description="Whether to enrich IPv4 addresses.",
        default=True,
    )
    enrich_ipv6: bool = Field(
        description="Whether to enrich IPv6 addresses.",
        default=True,
    )
    enrich_domain: bool = Field(
        description="Whether to enrich domain names.",
        default=True,
    )
    min_score: int = Field(
        description="Minimum risk score (0-100) required to report a finding.",
        default=0,
        ge=0,
        le=100,
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the isMalicious connector."""

    connector: IsMaliciousConnectorConfig = Field(
        default_factory=IsMaliciousConnectorConfig
    )
    ismalicious: IsMaliciousConfig = Field(default_factory=IsMaliciousConfig)
