"""Connector configuration.

Values come from environment variables or `config.yml`.
"""

from datetime import timedelta
from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    ListFromString,
)
from pydantic import Field


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Connector-level configuration, with defaults for this connector."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="9d834b3d-f906-40f3-8dfa-f76fa926d794",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Offensive Agency",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, i.e. the types of entities it imports.",
        default=[
            "IPv4-Addr",
            "IPv6-Addr",
            "Domain-Name",
            "Indicator",
            "Tool",
            "Autonomous-System",
            "Country",
        ],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration. The source publishes new data once a day.",
        default=timedelta(hours=12),
    )


class OffensiveAgencyConfig(BaseConfigModel):
    """Configuration specific to the offensive.agency connector."""

    import_start_date: DatetimeFromIsoString = Field(
        description="On the first run, import the hosts and domain names seen since this date. "
        "Either an absolute date (e.g. '2026-10-21') or a duration relative to now "
        "(e.g. 'P7D' for the last 7 days). Later runs resume from the connector state.",
        default="P7D",
    )
    min_level: Literal["confirmed", "probable"] = Field(
        description="Minimum detection level to import. 'confirmed' requires two independent "
        "fingerprint families (or the ONYPHE 'Offensive Agent' device class), "
        "'probable' also imports detections based on a single family.",
        default="confirmed",
    )
    import_domains: bool = Field(
        description="Import the domain names that serve an agent console.",
        default=True,
    )
    indicator_validity: timedelta = Field(
        description="Validity of the indicators after the last observation of the host "
        "or domain name, as an ISO 8601 duration, strictly positive. Only used when "
        "indicator decay is disabled in OpenCTI: with decay enabled (the default), "
        "the decay rule sets the validity instead.",
        default=timedelta(days=30),
        gt=timedelta(0),
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All the configuration of the connector."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    offensive_agency: OffensiveAgencyConfig = Field(
        default_factory=OffensiveAgencyConfig
    )
