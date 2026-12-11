"""OpenCTI LogRhythm connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseStreamConnectorConfig,
    ListFromString,
)
from pydantic import Field, SecretStr


class LogrhythmConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the LogRhythm connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="bddfd745-040a-4cc3-9ed9-f5bc751f272b",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Logrhythm",
    )
    scope: ListFromString = Field(
        description=(
            "Not used by this stream connector. The events to process are "
            "selected by the live stream (`CONNECTOR_LIVE_STREAM_ID`)."
        ),
        default=["logrhythm"],
    )
    consumer_count: int = Field(
        description="Number of consumer threads used to push data to LogRhythm.",
        default=5,
        ge=1,
    )


class LogrhythmConfig(BaseConfigModel):
    """Settings specific to the LogRhythm connector."""

    url: str = Field(
        description="LogRhythm Admin API URL (e.g. https://LRIP:8501/lr-admin-api).",
    )
    token: SecretStr = Field(
        description="LogRhythm API token used for authentication.",
    )
    ssl_verify: bool = Field(
        description=(
            "Intended to verify the SSL certificate of the LogRhythm API. "
            "Currently not applied: list lookup, list creation and item "
            "creation requests never verify the certificate, and item "
            "deletion requests always do."
        ),
        default=False,
    )
    entity: str = Field(
        description=(
            "LogRhythm entity name owning the lists "
            "(from the LogRhythm console or the /identities/ API)."
        ),
    )
    list_name: str = Field(
        description=(
            "Base name of the LogRhythm lists: one list is created per observable "
            "type (e.g. `prefix` gives `prefix_Url`)."
        ),
        default="prefix",
    )
    ignore_types: ListFromString = Field(
        description=(
            "Comma-separated list of STIX `type` values of the stream payload "
            "to ignore (e.g. `label`, `marking-definition`, `identity`). "
            "Events whose `type` is in this list are skipped."
        ),
        default=["label", "marking-definition", "identity", "organization"],
    )


class MetricsConfig(BaseConfigModel):
    """Settings of the optional Prometheus metrics server."""

    enable: bool = Field(
        description="Whether to expose Prometheus metrics.",
        default=True,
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
    """Settings of the LogRhythm connector."""

    connector: LogrhythmConnectorConfig = Field(
        default_factory=LogrhythmConnectorConfig
    )
    logrhythm: LogrhythmConfig = Field(default_factory=LogrhythmConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)
