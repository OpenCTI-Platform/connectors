"""Settings of the MITRE ATT&CK shared store, read from the environment."""

from pathlib import Path
from typing import Any

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MITRE_ATTACK_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)


class MitreAttackSettings(BaseSettings):
    """Every field has a default, so the settings load with no value supplied.

    No ``env_file`` here: the tool or the connector loads its .env into the
    environment, and a second .env read from the current directory could disagree."""

    model_config = SettingsConfigDict(populate_by_name=True)

    bundle_url: str = Field(
        default=MITRE_ATTACK_ENTERPRISE_URL,
        validation_alias="MITRE_ATTACK_BUNDLE_URL",
        description="URL of the MITRE ATT&CK enterprise STIX bundle.",
    )
    local_file_path: Path | None = Field(
        default=None,
        validation_alias="MITRE_ATTACK_LOCAL_FILE_PATH",
        description=(
            "Path of a local copy of the bundle. When set, the bundle is read from this "
            "file and the URL is not requested. An empty value means unset."
        ),
    )

    @field_validator("local_file_path", mode="before")
    @classmethod
    def _empty_path_is_unset(cls, value: Any) -> Any:
        return None if isinstance(value, str) and not value.strip() else value
