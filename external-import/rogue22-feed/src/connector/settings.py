"""Connector configuration.

    - `ExternalImportConnectorConfig`: the options common to every
      `EXTERNAL_IMPORT` connector, with this connector's defaults.
    - `Rogue22FeedConfig`: the options specific to the Rogue22 feed (API key,
      which addresses to import and how many).

Values come from environment variables or `config.yml`. Pydantic validates
them at start-up.
"""

from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Options common to every `EXTERNAL_IMPORT` connector."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="8a1f2c7e-5d3b-4e0a-9b64-7c2d91e0f3a5",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Rogue22 Feed",
    )
    scope: ListFromString = Field(
        description="The scope of the connector: the types of entities it imports.",
        default=["Indicator", "IPv4-Addr", "IPv6-Addr"],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration (e.g. `PT1H` for one hour).",
        default=timedelta(hours=1),
    )


class Rogue22FeedConfig(BaseConfigModel):
    """Options specific to the Rogue22 feed."""

    api_base_url: HttpUrl = Field(
        description="Rogue22 API base URL.",
        default=HttpUrl("https://api.rogue22.net/v1"),
    )
    api_key: SecretStr = Field(
        description="Rogue22 API key with realtime data "
        "(create one on https://rogue22.com/account)."
    )
    window_days: int = Field(
        description="How many days back the list looks.",
        default=1,
        ge=1,
        le=90,
    )
    min_attempts: int = Field(
        description="Minimum login attempts for an address to be imported.",
        default=3,
        ge=1,
    )
    min_sensors: int = Field(
        description="Minimum number of independent Rogue22 sensors that must have seen "
        "the address. 3 or more is a strong sign of a real scanner.",
        default=3,
        ge=1,
    )
    min_confidence: int = Field(
        description="Minimum Rogue22 confidence (0 to 100) for an address to be imported. "
        "80 or more is high.",
        default=80,
        ge=0,
        le=100,
    )
    max_indicators: int = Field(
        description="Most addresses imported in one run, highest confidence first. "
        "A guard against flooding the platform.",
        default=5000,
        ge=1,
    )
    indicator_ttl_hours: int = Field(
        description="How long, in hours, each indicator is valid "
        "(OpenCTI decay rules can shorten or replace it).",
        default=48,
        ge=1,
        le=720,
    )
    tlp_level: TLPLevel = Field(
        description="TLP marking applied to every object the connector creates. "
        "Rogue22 data is for the customer's own organisation, hence amber+strict.",
        default=TLPLevel.AMBER_STRICT,
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All the configuration of the connector."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    rogue22_feed: Rogue22FeedConfig = Field(default_factory=Rogue22FeedConfig)
