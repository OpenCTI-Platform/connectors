"""Connector configuration models."""

from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Connector-level configuration, with defaults for this connector."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="735f17c7-2136-4cd0-8d84-94250d88d0ff",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Aikido Security",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, e.g. the types of entities it imports.",
        default=["Software", "Indicator"],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration (e.g. `PT6H` for six hours).",
        default=timedelta(hours=6),
    )


class AikidoSecurityConfig(BaseConfigModel):
    """Configuration specific to the Aikido Security connector."""

    client_id: str = Field(
        description="Client ID of the Aikido API client "
        "(created in Aikido under Integrations > API).",
    )
    client_secret: SecretStr = Field(
        description="Client secret of the Aikido API client.",
    )
    api_base_url: HttpUrl = Field(
        description="Aikido host of the workspace region: `https://app.aikido.dev` (EU), "
        "`https://app.us.aikido.dev`, `https://app.au.aikido.dev` or `https://app.me.aikido.dev`.",
        default=HttpUrl("https://app.aikido.dev"),
    )
    import_start_date: DatetimeFromIsoString = Field(
        description="Start date of the first import, as an absolute ISO 8601 date "
        "(e.g. `2026-01-01T00:00:00Z`) or a duration before now (e.g. `P30D`). "
        "Later runs resume from the connector state.",
        default="P30D",
    )
    tlp_level: TLPLevel = Field(
        description="TLP marking applied to every object the connector creates.",
        default=TLPLevel.CLEAR,
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All the configuration of the connector."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    aikido_security: AikidoSecurityConfig = Field(
        default_factory=AikidoSecurityConfig,
    )
