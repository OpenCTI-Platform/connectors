"""Connector configuration."""

from connectors_sdk import (
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every internal enrichment connector."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="6f1c2a7e-3b9d-4c58-9a41-2d7e5b0c8f13",
    )
    name: str = Field(
        description="The name of the connector.",
        default="NRD Lookup Table",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["Domain-Name", "Hostname"],
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "The lookup runs inside the connector: the value is not sent to any service.",
        default=TLPLevel.RED,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
