"""OpenCTI Sekoia Intel connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseStreamConnectorConfig,
    ListFromString,
)
from pydantic import Field, SecretStr


class SekoiaIntelConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the Sekoia Intel connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="cf386bda-4620-4cb5-982e-f32eb25cc3a1",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Sekoia.io Intel Stream",
    )
    scope: ListFromString = Field(
        description=(
            "Not used by this stream connector: the filters of the live stream "
            "decide which entities are sent to it. Only indicators with a STIX "
            "pattern are handled."
        ),
        default=["indicator"],
    )


class SekoiaIntelConfig(BaseConfigModel):
    """Settings specific to the Sekoia Intel connector."""

    url: str = Field(
        description=(
            "The Sekoia.io IOC collections endpoint, for example "
            "`https://api.sekoia.io/v2/inthreat/ioc-collections`. "
            "The connector appends `/<ioc_collection_uuid>/indicators/...` to it."
        ),
    )
    apikey: SecretStr = Field(
        description="The Sekoia.io API key, sent as a bearer token.",
    )
    ioc_collection_uuid: str = Field(
        description=(
            "The UUID of the Sekoia.io IOC collection to push indicators to. "
            "The collection must already exist: the connector does not create it."
        ),
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Sekoia Intel connector."""

    connector: SekoiaIntelConnectorConfig = Field(
        default_factory=SekoiaIntelConnectorConfig
    )
    sekoia_intel: SekoiaIntelConfig = Field(default_factory=SekoiaIntelConfig)
