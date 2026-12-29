"""OpenCTI Hygiene connector settings module."""

from typing import Annotated

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, StringConstraints

# The settings of the connector were validated this way before the migration
NonEmptyStr = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Defaults of the `connector` section for the Hygiene connector."""

    id: str = Field(
        description="A unique identifier for this connector instance.",
        default="hygiene--c5079b30-4c65-45f0-b02c-eb51a3794b82",
    )
    name: str = Field(
        description="Name of the connector.",
        default="Hygiene",
    )
    scope: ListFromString = Field(
        description="The scope defines the set of entity types that the enrichment connector is allowed to process.",
        default=[
            "IPv4-Addr",
            "IPv6-Addr",
            "Artifact",
            "Domain-Name",
            "StixFile",
            "Indicator",
        ],
    )
    auto: bool = Field(
        description="Enables or disables automatic enrichment of observables for OpenCTI.",
        default=True,
    )


class HygieneConfig(BaseConfigModel):
    """Settings specific to the Hygiene connector."""

    warninglists_slow_search: bool = Field(
        description="Enable slow search mode for the warning lists. If true, uses the most appropriate search method. Can be slower. Default: exact match.",
        default=False,
    )
    label_name: NonEmptyStr = Field(
        description="Set the label name.",
        default="hygiene",
    )
    label_color: NonEmptyStr = Field(
        description="Color to use for the label.",
        default="#fc0341",
    )
    label_parent_name: NonEmptyStr = Field(
        description="Label name to be used when enriching sub-domains.",
        default="hygiene_parent",
    )
    label_parent_color: NonEmptyStr = Field(
        description="Color to use for the label when enriching subdomains.",
        default="#fc0341",
    )
    lists_include: ListFromString = Field(
        description='Comma-separated list or JSON array of list names ("name" attribute in pymispwarninglists) to include in search results. If specified, any match not in these lists will be ignored.',
        default=[],
    )
    lists_exclude: ListFromString = Field(
        description='Comma-separated list or JSON array of list names ("name" attribute in pymispwarninglists) to exclude from search results. If specified, any match in these lists will be ignored. Note that an indicator or an observable might still be matched if it appears in a list not included here.',
        default=[],
    )
    enrich_subdomains: bool = Field(
        description="Enable enrichment of sub-domains, This option will add 'hygiene_parent' label and ext refs of the parent domain to the subdomain, if sub-domain is not found but parent is.",
        default=False,
    )
    max_workers: int | None = DeprecatedField(
        deprecated="This setting is ignored: messages are processed one at a time.",
        description="Deprecated and ignored. Messages are processed one at a time, so that their errors are reported in OpenCTI.",
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """Settings of the Hygiene connector."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    hygiene: HygieneConfig = Field(default_factory=HygieneConfig)
