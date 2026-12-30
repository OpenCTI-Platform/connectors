"""OpenCTI Stream Exporter connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class StreamExporterConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the Stream Exporter connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="269d097f-85d5-46cf-85df-0a076e6febfe",
    )
    name: str = Field(
        description="The name of the connector.",
        default="StreamExporterConnector",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["stream-exporter"],
    )
    live_stream_no_dependencies: bool = Field(
        description="Whether to ignore dependencies when processing events from the live stream.",
        default=False,
    )


class QueueConfig(BaseConfigModel):
    """Settings of the in-memory queue between the stream and the writer."""

    size: int = Field(
        description="Maximum number of stream events waiting in the queue.",
        default=1_000,
    )


class MinioConfig(BaseConfigModel):
    """Settings of the MinIO destination."""

    endpoint: str = Field(description="MinIO server endpoint (host name).")
    port: int = Field(description="MinIO server port.")
    bucket: str = Field(
        description="MinIO bucket name (created if it does not exist).",
    )
    folder: str = Field(description="Folder within the bucket where events are stored.")
    access_key: SecretStr = Field(description="MinIO access key.")
    secret_key: SecretStr = Field(description="MinIO secret key.")
    secure: bool = Field(description="Whether to use SSL.", default=False)
    cert_check: bool = Field(
        description="Whether to verify the SSL certificate.",
        default=True,
    )


class WriteConfig(BaseConfigModel):
    """Settings of the bulk writing to MinIO."""

    every_sec: int = Field(
        description="Number of seconds between two writes to MinIO.",
        default=900,
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the Stream Exporter connector."""

    connector: StreamExporterConnectorConfig = Field(
        default_factory=StreamExporterConnectorConfig
    )
    queue: QueueConfig = Field(default_factory=QueueConfig)
    minio: MinioConfig = Field(default_factory=MinioConfig)
    write: WriteConfig = Field(default_factory=WriteConfig)
