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
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="6f4dc879-6d6b-440d-86dc-341086556b12",
    )
    name: str = Field(
        description="The name of the connector.",
        default="QRadar",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["qradar"],
    )


class QRadarConfig(BaseConfigModel):
    """Settings specific to the QRadar connector."""

    url: str = Field(description="QRadar REST API URL.")
    token: SecretStr = Field(description="QRadar API token.")
    ssl_verify: bool = Field(
        description="Whether to verify the SSL certificate of the QRadar API.",
        default=True,
    )
    reference_name: str = Field(
        description="Base name of the QRadar reference sets managed by the connector.",
        default="OpenCTI",
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the QRadar connector."""

    connector: QRadarConnectorConfig = Field(default_factory=QRadarConnectorConfig)
    qradar: QRadarConfig = Field(default_factory=QRadarConfig)
