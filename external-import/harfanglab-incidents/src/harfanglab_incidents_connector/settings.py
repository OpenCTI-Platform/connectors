"""OpenCTI Harfanglab Incidents connector settings module."""

from datetime import timedelta
from typing import Any, Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    ListFromString,
)
from pydantic import ConfigDict, Field, SecretStr, field_validator


class HarfanglabIncidentsConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Harfanglab Incidents connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="50ae36bd-47f8-4802-b878-796c65c73de4",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Harfanglab Incidents Connector",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["harfanglab"],
    )
    duration_period: timedelta = Field(
        description=(
            "The period of time to await between two runs of the connector, "
            "in ISO-8601 duration format."
        ),
        default=timedelta(minutes=5),
    )


class HarfanglabIncidentsConfig(BaseConfigModel):
    """Settings specific to the Harfanglab Incidents connector."""

    url: str = Field(description="The URL of the HarfangLab instance.")
    ssl_verify: bool = Field(
        description="Enable the SSL certificate check.", default=True
    )
    token: SecretStr = Field(description="The token of the HarfangLab user.")
    import_threats: bool = Field(
        description=(
            "If true, threats are imported too (as Case Incidents), otherwise only "
            "alerts are imported (as Incidents)."
        ),
        default=False,
    )
    alert_statuses: str = Field(
        description=(
            "Comma-separated alert statuses to import. "
            "Available: new, investigating, false_positive, closed."
        ),
    )
    alert_types: str = Field(
        description=(
            "Comma-separated alert types to import. Available: yara, sigma, ioc."
        ),
    )
    default_marking: Literal["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:RED"] = Field(
        description=(
            "TLP marking applied to all imported entities. "
            "Accepted values: TLP:CLEAR, TLP:GREEN, TLP:AMBER, TLP:RED."
        ),
        default="TLP:CLEAR",
    )
    default_score: int | None = Field(
        description=(
            "Default score (0 to 100) of the imported indicators and observables. "
            "No score is set when left empty."
        ),
        default=None,
        ge=0,
        le=100,
    )
    import_start_date: str = Field(
        description=(
            "Date to start the import from (YYYY-MM-DD), used when the connector "
            "state has no last imported datetime."
        ),
        default="1970-01-01",
    )

    @field_validator("url")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @field_validator("default_score", mode="before")
    @classmethod
    def _empty_score_to_none(cls, value: Any) -> Any:
        # Legacy get_config_variable returned the default (None) for an empty value.
        return None if value == "" else value


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Harfanglab Incidents connector."""

    # Errors raised on a section include its raw input (token included): hide it.
    model_config = ConfigDict(hide_input_in_errors=True)

    connector: HarfanglabIncidentsConnectorConfig = Field(
        default_factory=HarfanglabIncidentsConnectorConfig
    )
    harfanglab_incidents: HarfanglabIncidentsConfig = Field(
        default_factory=HarfanglabIncidentsConfig
    )
