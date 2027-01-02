"""Connector configuration."""

from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, field_validator

# Controlled list of the Athar specification (section 7)
CATEGORIES = [
    "c2",
    "offensive-tool",
    "phishing-kit",
    "malware-panel",
    "remote-access",
    "ai-infrastructure",
    "network-appliance",
    "ics",
    "iot",
    "cms",
    "web-server",
    "database",
]
DEFAULT_CATEGORIES = ["c2", "malware-panel", "phishing-kit", "offensive-tool"]


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Options common to external import connectors, with Athar defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="5f0c9a3e-7d0b-4c4e-9a57-2b6f8e1d4a90",
    )
    name: str = Field(description="The name of the connector.", default="Athar")
    scope: ListFromString = Field(
        description="The scope of the connector.", default=["Indicator"]
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs, as an ISO 8601 duration.",
        default=timedelta(days=1),
    )


class AtharConfig(BaseConfigModel):
    """Options of the Athar connector."""

    git_ref: str = Field(
        description="Branch, tag or commit of Athar-HQ/Athar to import rules from. "
        "Set a commit SHA to freeze the rules.",
        default="main",
        min_length=1,
    )
    categories: ListFromString = Field(
        description="Rule categories to import, comma-separated. "
        f"Possible values: {', '.join(CATEGORIES)}.",
        default=DEFAULT_CATEGORIES,
    )
    import_attack_patterns: bool = Field(
        description="Link indicators to the ATT&CK techniques tagged on their rule.",
        default=True,
    )
    tlp_level: TLPLevel = Field(
        description="TLP marking applied to every imported object.",
        default=TLPLevel.CLEAR,
    )

    @field_validator("categories")
    @classmethod
    def _check_categories(cls, values: list[str]) -> list[str]:
        unknown = sorted(set(values) - set(CATEGORIES))
        if unknown or not values:
            raise ValueError(
                f"Unknown categories: {', '.join(unknown) or 'none given'}. "
                f"Possible values: {', '.join(CATEGORIES)}."
            )
        return values


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All the configuration of the connector."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    athar: AtharConfig = Field(default_factory=AtharConfig)
