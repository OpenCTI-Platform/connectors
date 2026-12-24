"""OpenCTI Webhook connector settings module."""

from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, HttpUrl, SecretStr


class WebhookConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the Webhook connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="6581e610-5650-436c-91b9-d1d2c4bc37a8",
    )
    name: str = Field(
        description="The name of the connector.",
        default="OpenCTI Webhook Stream Connector",
    )
    scope: ListFromString = Field(
        description="Not used by this stream connector: the filters of the live stream decide which events are sent.",
        default=["webhook"],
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
        description="Number of consumer threads that push events to the webhook.",
        default=10,
        ge=1,
    )


class WebhookConfig(BaseConfigModel):
    """Settings specific to the Webhook connector."""

    type: Literal["URL"] = Field(
        description="The type of webhook integration (only `URL` is supported).",
    )
    url: HttpUrl = Field(
        description="The destination URL of the webhook POST requests.",
    )
    auth_type: Literal["NONE", "TOKEN"] = Field(
        description=(
            "The authentication type. `NONE` sends no authentication header; "
            "`TOKEN` sends `<header>: <token>` with the configured `header` and `token`."
        ),
        default="NONE",
    )
    header: str | None = Field(
        description="The name of the header carrying the token (when `auth_type` is `TOKEN`).",
        default=None,
    )
    token: SecretStr | None = Field(
        description="The authentication token value (when `auth_type` is `TOKEN`).",
        default=None,
    )


class MetricsConfig(BaseConfigModel):
    """Settings of the Prometheus metrics server."""

    enable: bool = Field(
        description="Whether to enable the Prometheus metrics server.",
        default=False,
    )
    addr: str = Field(
        description="The bind address of the metrics endpoint.",
        default="0.0.0.0",
    )
    port: int = Field(
        description="The port of the metrics endpoint.",
        default=9113,
        ge=1,
        le=65535,
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the Webhook connector."""

    connector: WebhookConnectorConfig = Field(default_factory=WebhookConnectorConfig)
    webhook: WebhookConfig = Field(default_factory=WebhookConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
