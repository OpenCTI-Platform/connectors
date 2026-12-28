"""OpenCTI QRadar connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class QRadarConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the QRadar connector."""

    id: str = Field(
        description="A UUID v4 that uniquely identifies this connector instance in OpenCTI.",
        default="6f4dc879-6d6b-440d-86dc-341086556b12",
    )
    name: str = Field(
        description="Display name of the connector in OpenCTI.",
        default="QRadar",
    )
    scope: ListFromString = Field(
        description="Scope of the connector, as a comma-separated list in environment variables. It identifies the data the connector handles and is not used to filter stream events.",
        default=["qradar"],
    )


class QRadarConfig(BaseConfigModel):
    """Settings specific to the QRadar connector."""

    url: str = Field(
        description="Base URL of the IBM QRadar REST API, for example https://qradar.example.com. A trailing slash is removed."
    )
    token: SecretStr = Field(
        description="QRadar authorized service token (SEC header) with permission to manage reference sets."
    )
    ssl_verify: bool = Field(
        description="Whether to verify the TLS certificate of the QRadar API. Set to false only for testing with self-signed certificates.",
        default=True,
    )
    reference_name: str = Field(
        description="Base name of the QRadar reference sets managed by the connector. One set is created per observable type, named '<base name> - <type label>', for example 'OpenCTI - IPv4 Addresses' or 'OpenCTI - Domain Names'.",
        default="OpenCTI",
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the QRadar connector."""

    connector: QRadarConnectorConfig = Field(default_factory=QRadarConnectorConfig)
    qradar: QRadarConfig = Field(default_factory=QRadarConfig)
