"""OpenCTI Chronicle connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseStreamConnectorConfig,
    ListFromString,
)
from pydantic import Field, SecretStr


class ChronicleConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the Chronicle connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="7d76a256-1ac6-4d4f-ab67-73ab151118f3",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Chronicle",
    )
    scope: ListFromString = Field(
        description=(
            "Not used by this stream connector. The events to process are "
            "selected by the live stream (`CONNECTOR_LIVE_STREAM_ID`)."
        ),
        default=["chronicle"],
    )
    consumer_count: int = Field(
        description="Number of consumer threads used to push data to Chronicle.",
        default=10,
        ge=1,
    )


class ChronicleConfig(BaseConfigModel):
    """Settings specific to the Chronicle connector."""

    url: str = Field(
        description="The Chronicle API URL (e.g. https://backstory.googleapis.com).",
    )
    list_name: str = Field(
        description="The name of the Chronicle reference list to populate.",
    )
    project_id: str = Field(
        description="The `project_id` from the Google service account JSON.",
    )
    private_key_id: SecretStr = Field(
        description="The `private_key_id` from the Google service account JSON.",
    )
    private_key: SecretStr = Field(
        description="The `private_key` from the Google service account JSON.",
    )
    client_email: str = Field(
        description="The `client_email` from the Google service account JSON.",
    )
    client_id: str = Field(
        description="The `client_id` from the Google service account JSON.",
    )
    auth_uri: str = Field(
        description="The `auth_uri` from the Google service account JSON.",
    )
    token_uri: str = Field(
        description="The `token_uri` from the Google service account JSON.",
    )
    auth_provider_cert: str = Field(
        description=(
            "The `auth_provider_x509_cert_url` from the Google service account JSON."
        ),
    )
    client_cert_url: str = Field(
        description=(
            "The `client_x509_cert_url` from the Google service account JSON."
        ),
    )
    ignore_types: ListFromString = Field(
        description=(
            "Comma-separated list of STIX `type` values of the stream payload "
            "to ignore (e.g. `relationship`, `marking-definition`). "
            "Events whose `type` is in this list are skipped."
        ),
        default=["relationship", "marking-definition"],
    )


class MetricsConfig(BaseConfigModel):
    """Settings of the optional Prometheus metrics server."""

    enable: bool = Field(
        description="Whether to expose Prometheus metrics.",
        default=False,
    )
    port: int = Field(
        description="Port on which metrics should be exposed.",
        default=9113,
        ge=1,
        le=65535,
    )
    addr: str = Field(
        description="IP address on which metrics should be exposed.",
        default="0.0.0.0",
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Chronicle connector."""

    connector: ChronicleConnectorConfig = Field(
        default_factory=ChronicleConnectorConfig
    )
    chronicle: ChronicleConfig = Field(default_factory=ChronicleConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
