"""Parameters of the tool itself, read from the same environment as the provider settings."""

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ToolSettings(BaseSettings):
    """Each field is read from the environment variable named in its alias, under a
    prefix of its own, so that it never collides with a provider variable."""

    model_config = SettingsConfigDict(populate_by_name=True)

    output_dir: Path = Field(
        default=Path("output"),
        validation_alias="TEST_CONNECTOR_OUTPUT_DIR",
        description="Folder where the bundles are written, one sub-folder per provider.",
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(
        default="INFO",
        validation_alias="TEST_CONNECTOR_LOG_LEVEL",
        description="Level of the log written to standard error.",
    )
