"""Connector configuration models.

The connector has no option of its own: it makes no external call and only
reads the certificate it enriches. `InternalEnrichmentConnectorConfig` below
sets the defaults of the options common to every `INTERNAL_ENRICHMENT`
connector.

The values are read from environment variables or from `config.yml` (see
`config.yml.sample`).
"""

from connectors_sdk import (
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Options common to every `INTERNAL_ENRICHMENT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="e3159c2c-f07e-4b03-9df2-4e4fd41d1d25",
    )
    name: str = Field(
        description="The name of the connector.",
        default="X509 Quantum Readiness",
    )
    scope: ListFromString = Field(
        description="The OpenCTI entity types the connector enriches.",
        default=["X509-Certificate"],
    )
    auto: bool = Field(
        description="Whether the connector enriches every certificate when it is created. "
        "The connector makes no external call, so automatic enrichment costs no quota.",
        default=True,
    )
    auto_update: bool = Field(
        description="Whether the connector enriches a certificate again when it is updated. "
        "A certificate often gets its algorithms after its creation, from another enrichment.",
        default=True,
    )
    max_tlp: TLPLevel = Field(
        description="The highest TLP of the entities the connector is allowed to enrich. "
        "The connector never sends data outside OpenCTI, so every TLP is allowed by default.",
        default=TLPLevel.RED,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """All the configuration of the connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
