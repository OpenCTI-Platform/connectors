"""Connector configuration models for the 0DIN Threat Feed connector."""

from datetime import timedelta
from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, SecretStr, field_validator


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Connector-level configuration for the 0DIN Threat Feed connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="c48348e3-88c4-4583-a862-c93f104b232e",
    )
    name: str = Field(
        description="The name of the connector.",
        default="0DIN Threat Feed",
    )
    scope: ListFromString = Field(
        description="The entity types this connector imports into OpenCTI.",
        default=["Report", "Vulnerability", "Software", "Indicator", "AI-Prompt"],
    )
    log_level: Literal["debug", "info", "warn", "warning", "error"] = Field(
        description="The minimum level of logs to display.",
        default="error",
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration (e.g. `PT1H` for one hour)",
        default=timedelta(hours=1),
    )


class OdinConfig(BaseConfigModel):
    """Configuration specific to the 0DIN Threat Feed API."""

    api_url: str = Field(
        description="Base URL of the 0DIN API.",
        default="https://0din.ai",
    )
    api_key: SecretStr | None = Field(
        description="Optional 0DIN API key. Required to import the gated JSON "
        "threat feed (prompts). Without a key, only the public STIX disclosures "
        "feed is imported.",
        default=None,
    )

    @field_validator("api_key", mode="before")
    @classmethod
    def _normalize_empty_api_key(cls, value: object) -> object:
        """Treat an empty or whitespace-only API key as unset."""
        if isinstance(value, SecretStr):
            return value if value.get_secret_value().strip() else None
        if isinstance(value, str) and not value.strip():
            return None
        return value

    tlp_level: TLPLevel = Field(
        description="Default TLP marking applied to every object this connector creates.",
        default=TLPLevel.CLEAR,
    )
    import_since: DatetimeFromIsoString = Field(
        description="The start date (ISO 8601 format or relative duration like "
        "'P30D') for importing threat feed reports on the first run. Subsequent "
        "runs resume from the connector state.",
        default="P30D",
    )
    import_public_disclosures: bool = Field(
        description="Enable/disable importing the public STIX disclosures feed.",
        default=True,
    )
    import_threat_feed: bool = Field(
        description="Enable/disable importing the gated JSON threat feed. "
        "Requires an API key.",
        default=True,
    )
    page_size: int = Field(
        description="Number of records requested per API page.",
        default=100,
        ge=1,
        le=1000,
    )
    max_pages: int = Field(
        description="Maximum number of API pages fetched per feed and run.",
        default=100,
        ge=1,
    )
    request_timeout: int = Field(
        description="Per-request timeout in seconds for calls to the 0DIN API.",
        default=60,
        ge=1,
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """Aggregates all configuration objects the connector needs."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig,
    )
    odin: OdinConfig = Field(
        default_factory=OdinConfig,
    )
