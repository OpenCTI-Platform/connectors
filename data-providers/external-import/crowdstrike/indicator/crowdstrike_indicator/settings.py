"""Settings of the CrowdStrike indicators provider, read from the environment."""

from datetime import datetime
from typing import Annotated, Any

from pydantic import Field, HttpUrl, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Connector default (external-import/crowdstrike/src/crowdstrike_feeds_connector/settings.py:195).
DEFAULT_EXCLUDE_TYPES = ["hash_ion", "hash_md5", "hash_sha1", "password", "username"]


class CrowdStrikeIndicatorsSettings(BaseSettings):
    """Each field is read from the environment variable named in its alias, so
    that a validation error names the variable to set."""

    model_config = SettingsConfigDict(populate_by_name=True)

    client_id: SecretStr = Field(validation_alias="CROWDSTRIKE_CLIENT_ID")
    client_secret: SecretStr = Field(validation_alias="CROWDSTRIKE_CLIENT_SECRET")
    base_url: HttpUrl = Field(
        default=HttpUrl("https://api.crowdstrike.com"),
        validation_alias="CROWDSTRIKE_BASE_URL",
    )
    indicator_exclude_types: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: list(DEFAULT_EXCLUDE_TYPES),
        validation_alias="CROWDSTRIKE_INDICATOR_EXCLUDE_TYPES",
        description="Comma-separated indicator types left out of the poll (FQL type:!).",
    )
    indicator_start_date: datetime | None = Field(
        default=None,
        validation_alias="CROWDSTRIKE_INDICATOR_START_DATE",
        description="Start of the first poll (ISO 8601). Default: 30 days before the first poll.",
    )

    @field_validator("indicator_exclude_types", mode="before")
    @classmethod
    def _split_comma_separated(cls, value: Any) -> Any:
        """``a,b,c`` from the environment, as the connector reads it (ListFromString)."""
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value
