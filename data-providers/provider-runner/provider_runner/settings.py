"""Settings of the runner itself, read from the environment next to the provider settings."""

from datetime import timedelta
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class RunnerSettings(BaseSettings):
    """Each field is read from the environment variable named in its alias. An empty value
    means unset."""

    model_config = SettingsConfigDict(env_ignore_empty=True)

    output_path: Path = Field(
        default=Path("output"),
        validation_alias="PROVIDER_RUNNER_OUTPUT_PATH",
        description="Folder of the files; a relative path is relative to the current directory.",
    )
    limit: int | None = Field(
        default=None,
        ge=1,
        validation_alias="PROVIDER_RUNNER_LIMIT",
        description="Process at most this many ids. Default: all of them.",
    )
    lookback: timedelta = Field(
        default=timedelta(hours=1),
        gt=timedelta(0),
        validation_alias="PROVIDER_RUNNER_LOOKBACK",
        description="Poll from this long before now, as an ISO 8601 duration (PT1H, P1D).",
    )
    save_native: bool = Field(
        default=False,
        validation_alias="PROVIDER_RUNNER_SAVE_NATIVE",
        description="Also write the native model of each element.",
    )
