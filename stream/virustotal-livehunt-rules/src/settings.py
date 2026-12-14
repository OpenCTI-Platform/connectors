"""OpenCTI VirusTotal Livehunt Rules connector settings module."""

import ast

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr, field_validator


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
        description=(
            "Not used by this stream connector: the filters of the live stream "
            "decide which YARA indicators are handled."
        ),
        default=["yara"],
    )


class VirusTotalLivehuntRulesConfig(BaseConfigModel):
    """Settings specific to the VirusTotal Livehunt Rules connector."""

    token: SecretStr = Field(
        description="VirusTotal API token with Livehunt access.",
    )
    notification_emails: str = Field(
        description=(
            "List of emails to notify when a Livehunt rule matches. The value is a "
            "Python or JSON list literal, quoted as a string in `config.yml`, "
            'for example \'["user1@example.com", "user2@example.com"]\'.'
        ),
        default="[]",
    )
    shared_owners: str = Field(
        description=(
            "List of VirusTotal user or group IDs to share the Livehunt rules with. "
            "The value is a Python or JSON list literal, quoted as a string in "
            '`config.yml`, for example \'["user1", "user2"]\'.'
        ),
        default="[]",
    )

    @field_validator("notification_emails", "shared_owners")
    @classmethod
    def _validate_list_literal(cls, value: str) -> str:
        """Require a list literal of strings, as the connector parses it later."""
        try:
            parsed = ast.literal_eval(value)
        except (ValueError, SyntaxError) as err:
            raise ValueError(
                f"{value!r} is not a list literal, expected for example "
                "'[\"a@example.com\"]'"
            ) from err
        if not isinstance(parsed, list) or not all(
            isinstance(item, str) for item in parsed
        ):
            raise ValueError(
                f"{value!r} must be a list of strings, expected for example "
                "'[\"a@example.com\"]'"
            )
        return value


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the VirusTotal Livehunt Rules connector."""

    connector: VirusTotalLivehuntRulesConnectorConfig = Field(
        default_factory=VirusTotalLivehuntRulesConnectorConfig
    )
    virustotal_livehunt: VirusTotalLivehuntRulesConfig = Field(
        default_factory=VirusTotalLivehuntRulesConfig
    )
