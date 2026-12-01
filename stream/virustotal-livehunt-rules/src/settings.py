"""OpenCTI VirusTotal Livehunt Rules connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class VirusTotalLivehuntRulesConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the VirusTotal Livehunt Rules connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="8aac04f0-351e-4a0f-ace5-3e61672afc16",
    )
    name: str = Field(
        description="The name of the connector.",
        default="VirusTotal LiveHunts",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["yara"],
    )


class VirusTotalLivehuntRulesConfig(BaseConfigModel):
    """Settings specific to the VirusTotal Livehunt Rules connector."""

    token: SecretStr = Field(
        description="VirusTotal API token with Livehunt access.",
    )
    notification_emails: str = Field(
        description=(
            "List of emails to notify when a Livehunt rule matches, written as a "
            'list literal, e.g. ["user1@example.com", "user2@example.com"].'
        ),
        default="[]",
    )
    shared_owners: str | None = Field(
        description=(
            "List of VirusTotal user or group IDs to share the Livehunt rules with, "
            'written as a list literal, e.g. ["user1", "user2"].'
        ),
        default=None,
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the VirusTotal Livehunt Rules connector."""

    connector: VirusTotalLivehuntRulesConnectorConfig = Field(
        default_factory=VirusTotalLivehuntRulesConnectorConfig
    )
    virustotal_livehunt: VirusTotalLivehuntRulesConfig = Field(
        default_factory=VirusTotalLivehuntRulesConfig
    )
