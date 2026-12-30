"""OpenCTI Tanium Incidents connector settings module."""

from datetime import timedelta
from typing import Any

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    DatetimeFromIsoString,
    ListFromString,
)
from pydantic import Field, SecretStr, field_validator


class TaniumIncidentsConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Tanium Incidents connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="851beaef-534a-494a-b8d8-be3eaf11b94f",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Tanium Threat Response Incidents",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["tanium"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(hours=12),
    )


class TaniumIncidentsConfig(BaseConfigModel):
    """Settings specific to the Tanium Incidents connector."""

    url: str = Field(description="The Tanium instance API URL.")
    url_console: str = Field(description="The Tanium instance console URL.")
    token: SecretStr = Field(description="The Tanium API token.")
    ssl_verify: bool = Field(
        description="Enable SSL certificate verification.",
        default=True,
    )
    import_alerts: bool = Field(
        description="Enable the import of the alerts as incidents.",
        default=True,
    )
    import_start_date: DatetimeFromIsoString | None = Field(
        description=(
            "Date to start the import from (ISO-8601 date or duration, e.g. "
            "'2024-01-01' or 'P30D'), used only if the connector state is not set. "
            "When unset (default), the import starts one year before the first run."
        ),
        default=None,
    )

    @field_validator("import_start_date", mode="before")
    @classmethod
    def _empty_import_start_date_to_none(cls, value: Any) -> Any:
        """Treat an empty string as unset (legacy samples shipped `''`)."""
        return None if value == "" else value


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Tanium Incidents connector."""

    connector: TaniumIncidentsConnectorConfig = Field(
        default_factory=TaniumIncidentsConnectorConfig
    )
    tanium_incidents: TaniumIncidentsConfig = Field(
        default_factory=TaniumIncidentsConfig
    )
