"""OpenCTI Elastic Security Intel connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseStreamConnectorConfig,
    ListFromString,
)
from pydantic import Field, SecretStr


class ElasticSecurityIntelConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the Elastic Security Intel connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="124643f8-a960-4413-80d2-c55f1b3dfc82",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Elastic Security Intel",
    )
    scope: ListFromString = Field(
        description=(
            "Not used by this stream connector: the filters of the live stream "
            "decide which data is sent to Elastic."
        ),
        default=["elastic-security-intel"],
    )


class ElasticSecurityIntelConfig(BaseConfigModel):
    """Settings specific to the Elastic Security Intel connector."""

    url: str = Field(
        description="Elasticsearch URL, for example `https://host:9200`.",
    )
    api_key: SecretStr = Field(
        description="Elasticsearch API key (Base64 encoded id:api_key).",
    )
    client_cert: str | None = Field(
        description="Path to the client certificate file (PEM format).",
        default=None,
    )
    client_key: str | None = Field(
        description="Path to the client key file (PEM format).",
        default=None,
    )
    ca_cert: str | None = Field(
        description="Path to the CA certificate file used to verify SSL certificates.",
        default=None,
    )
    verify_ssl: bool = Field(
        description="Whether to verify SSL certificates.",
        default=True,
    )
    index_name: str = Field(
        description="Name of the threat intelligence index (custom index with proper mappings).",
        default="logs-ti_custom_opencti.indicator",
    )
    kibana_url: str | None = Field(
        description=(
            "Kibana URL for SIEM rules. "
            "Auto-detected from the Elasticsearch URL if not set."
        ),
        default=None,
    )
    opencti_external_url: str | None = Field(
        description=(
            "Public URL of OpenCTI used for reference links in Elastic documents "
            "(not for API calls). Uses the OpenCTI URL if not set."
        ),
        default=None,
    )
    batch_size: int = Field(
        description=(
            "Number of observables per Elasticsearch bulk request (minimum 1)."
        ),
        default=100,
        ge=1,
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Elastic Security Intel connector."""

    connector: ElasticSecurityIntelConnectorConfig = Field(
        default_factory=ElasticSecurityIntelConnectorConfig
    )
    elastic_security: ElasticSecurityIntelConfig = Field(
        default_factory=ElasticSecurityIntelConfig
    )
