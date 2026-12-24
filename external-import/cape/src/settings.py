"""OpenCTI CAPE connector settings module."""

from datetime import timedelta
from typing import Annotated
from urllib.parse import urlparse

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from pydantic import AfterValidator, Field


def _check_http_url(value: str) -> str:
    """Reject a value that is not an http(s) URL with a host."""
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"must be an http(s) URL with a host, got '{value}'")
    return value


HttpUrlString = Annotated[str, AfterValidator(_check_http_url)]


class CapeConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the CAPE connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="24c56b1f-481a-4b3e-9847-7000771a906c",
    )
    name: str = Field(
        description="The name of the connector.",
        default="CAPE",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["cape"],
    )
    duration_period: timedelta = Field(
        description=(
            "The period of time to await between two runs of the connector, as an "
            "ISO-8601 duration (e.g. `PT30M`). It must be at least one second: "
            "a zero period is rejected."
        ),
        default=timedelta(minutes=30),
        ge=timedelta(seconds=1),
    )


class CapeConfig(BaseConfigModel):
    """Settings specific to the CAPE connector."""

    api_url: HttpUrlString = Field(
        description=(
            "The CAPE API endpoint, an http(s) URL "
            "(e.g. `https://cape.example.com/apiv2/`)."
        ),
    )
    base_url: HttpUrlString = Field(
        description=(
            "The CAPE web interface URL, an http(s) URL "
            "(e.g. `https://cape.example.com/`)."
        ),
    )
    create_indicators: bool = Field(
        description="Create indicators from the observables.",
        default=False,
    )
    enable_network_traffic: bool = Field(
        description="Create network traffic observables (very verbose).",
        default=False,
    )
    enable_registry_keys: bool = Field(
        description="Create registry key observables (very verbose).",
        default=False,
    )
    start_task_id: int = Field(
        description="The first CAPE task ID to synchronize from.",
        default=0,
    )
    report_score: int = Field(
        description=(
            "The minimum CAPE malscore required to create a report. A report is "
            "created when the integer part of the task malscore is greater than or "
            "equal to this value. Accepted values range from 0 to 10, the CAPE "
            "malscore scale. The default of 0 creates a report for every task."
        ),
        default=0,
        ge=0,
        le=10,
    )
    verify_ssl: bool = Field(
        description="Require SSL/TLS verification for the CAPE API connections.",
        default=True,
    )
    interval: int | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_DURATION_PERIOD' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="duration_period",
        new_value_factory=lambda minutes: timedelta(minutes=int(minutes)),
    )


class LegacyVerifyConfig(BaseConfigModel):
    """Legacy unprefixed `VERIFY_SSL` variable, read as section `verify`, key `ssl`."""

    ssl: bool | None = DeprecatedField(
        default=None,
        deprecated="Use 'CAPE_VERIFY_SSL' in the 'cape' section instead.",
        new_namespace="cape",
        new_namespaced_var="verify_ssl",
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the CAPE connector."""

    connector: CapeConnectorConfig = Field(default_factory=CapeConnectorConfig)
    cape: CapeConfig = Field(default_factory=CapeConfig)
    verify: LegacyVerifyConfig = Field(default_factory=LegacyVerifyConfig)
