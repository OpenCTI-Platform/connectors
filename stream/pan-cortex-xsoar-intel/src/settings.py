"""OpenCTI PAN Cortex XSOAR Intel connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import ConfigDict, Field, SecretStr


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
    live_stream_recover: bool = Field(
        description=(
            "Where the connector starts reading the live stream on its first run "
            "(no existing state). When `true`, it sends the current matching data "
            "from the OpenCTI database (up to `live_stream_recover_iso_date` if "
            "set) as an initial snapshot, then live events. When `false`, there "
            "is no database snapshot: without `live_stream_start_timestamp` it "
            "reads from the oldest event still kept in the platform stream "
            "(limited by the platform's `redis:trimming` setting, about one "
            "month by default), so older data that did not change since is "
            "never sent. Set `live_stream_start_timestamp` (epoch in "
            "milliseconds) to start from a point in time."
        ),
        default=True,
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

    # Set on the root model: pydantic reads it there, not on nested models.
    # Keeps the API keys out of validation errors (the entry point prints them).
    model_config = ConfigDict(hide_input_in_errors=True)

    connector: XSoarStreamConnectorConfig = Field(
        default_factory=XSoarStreamConnectorConfig
    )
    xsoar: XSoarConfig = Field(default_factory=XSoarConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
