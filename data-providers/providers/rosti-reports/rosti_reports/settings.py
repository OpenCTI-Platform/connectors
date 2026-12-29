"""Settings of the Rösti reports provider, read from the environment."""

from datetime import datetime

from pydantic import Field, HttpUrl, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class RostiReportsSettings(BaseSettings):
    """Each field is read from the environment variable named in its alias, so
    that a validation error names the variable to set."""

    model_config = SettingsConfigDict(populate_by_name=True)

    api_key: SecretStr = Field(validation_alias="ROSTI_API_KEY")
    api_base_url: HttpUrl = Field(
        default=HttpUrl("https://api.rosti.dev/v2"),
        validation_alias="ROSTI_API_BASE_URL",
    )
    reports_start_date: datetime | None = Field(
        default=None,
        validation_alias="ROSTI_REPORTS_START_DATE",
        description="Start of the first poll (ISO 8601). Default: 30 days before the first poll.",
    )
