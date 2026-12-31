"""Parameters of the tool itself, read from the same environment as the provider settings."""

from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


TOOL_DIR = Path(__file__).resolve().parent.parent
"""The folder of the tool, next to its package: the default output lives there, so the
bundles do not depend on the directory the tool is started from."""


class ToolSettings(BaseSettings):
    """Each field is read from the environment variable named in its alias, under a
    prefix of its own, so that it never collides with a provider variable."""

    model_config = SettingsConfigDict(populate_by_name=True)

    output_dir: Path = Field(
        default=TOOL_DIR / "output",
        validation_alias="CLI_TEST_CONNECTOR_OUTPUT_DIR",
        description=(
            "Folder where the bundles are written, one sub-folder per provider. Default: "
            "output/ in the tool's folder; a relative value is relative to the current directory."
        ),
    )
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = Field(
        default="INFO",
        validation_alias="CLI_TEST_CONNECTOR_LOG_LEVEL",
        description="Level of the log written to standard error.",
    )
