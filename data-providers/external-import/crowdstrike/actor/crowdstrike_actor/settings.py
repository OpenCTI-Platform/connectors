"""Settings of the CrowdStrike actors provider, read from the environment."""

from datetime import datetime

from pydantic import Field, HttpUrl, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class CrowdStrikeActorsSettings(BaseSettings):
    """Each field is read from the environment variable named in its alias, so
    that a validation error names the variable to set."""

    model_config = SettingsConfigDict(populate_by_name=True)

    client_id: SecretStr = Field(validation_alias="CROWDSTRIKE_CLIENT_ID")
    client_secret: SecretStr = Field(validation_alias="CROWDSTRIKE_CLIENT_SECRET")
    base_url: HttpUrl = Field(
        default=HttpUrl("https://api.crowdstrike.com"),
        validation_alias="CROWDSTRIKE_BASE_URL",
    )
    actor_start_date: datetime | None = Field(
        default=None,
        validation_alias="CROWDSTRIKE_ACTOR_START_DATE",
        description="Start of the first poll (ISO 8601). Default: 30 days before the first poll.",
    )
