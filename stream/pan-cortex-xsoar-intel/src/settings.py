"""OpenCTI PAN Cortex XSOAR Intel connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class XSoarStreamConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the PAN Cortex XSOAR Intel connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="0f49d351-40b1-4a91-8ad1-563c206f9d25",
    )
    name: str = Field(
        description="The name of the connector.",
        default="PAN Cortex XSOAR Intel",
    )
    scope: ListFromString = Field(
        description=(
            "The scope of the connector. Not used by this stream connector, "
            "kept for compatibility."
        ),
        default=["xsoar"],
    )
    consumer_count: int = Field(
        description="Number of consumer threads used to push data to PAN Cortex XSOAR.",
        default=10,
        ge=1,
    )


class XSoarConfig(BaseConfigModel):
    """Settings specific to the PAN Cortex XSOAR connection."""

    url: str = Field(
        description="XSOAR API URL (often prefixed with 'api-' in PAN cloud).",
    )
    key_id: SecretStr = Field(description="XSOAR API key ID.")
    key: SecretStr = Field(description="XSOAR API key.")
    ssl_verify: bool = Field(
        description="Whether to verify the SSL certificate of the XSOAR API.",
        default=True,
    )


class MetricsConfig(BaseConfigModel):
    """Settings of the Prometheus metrics endpoint."""

    enable: bool = Field(
        description="Whether to expose Prometheus metrics.",
        default=False,
    )
    port: int = Field(
        description="Port on which the metrics are exposed.",
        default=9113,
        ge=1,
        le=65535,
    )
    addr: str = Field(
        description="IP address on which the metrics are exposed.",
        default="0.0.0.0",  # nosec B104
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the PAN Cortex XSOAR Intel connector."""

    connector: XSoarStreamConnectorConfig = Field(
        default_factory=XSoarStreamConnectorConfig
    )
    xsoar: XSoarConfig = Field(default_factory=XSoarConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
