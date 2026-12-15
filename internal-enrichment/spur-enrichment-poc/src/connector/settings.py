from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from pydantic import Field, HttpUrl, SecretStr


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """
    Override the `BaseInternalEnrichmentConnectorConfig` to add parameters and/or defaults
    to the configuration for connectors of type `INTERNAL_ENRICHMENT`.
    """

    id: str = Field(
        description="The UUID of the connector.",
        default="e271cce5-fda5-40b8-9690-c02e5ca045a1",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Spur Enrichment (POC)",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    auto: bool = Field(
        description=(
            "Whether the connector should run automatically when an entity is created "
            "or updated. Each enrichment consumes one query of the Spur Context API quota."
        ),
        default=False,
    )


class SpurConfig(BaseConfigModel):
    """
    Define parameters and/or defaults for the configuration specific to the Spur enrichment connector.
    """

    api_base_url: HttpUrl = Field(
        description="Spur Context API base URL.",
        default="https://api.spur.us",
    )
    api_key: SecretStr = Field(description="Spur API token (Context API access).")
    tlp_level: Literal["clear", "white", "green", "amber", "amber+strict", "red"] = (
        Field(
            description="TLP marking applied to the objects created by the connector.",
            default="amber",
        )
    )
    default_score: int = Field(
        description=(
            "Base OpenCTI score of an IP that Spur flags with offensive risks "
            "(AD_FRAUD, CALLBACK_PROXY, LOGIN_BRUTEFORCE, WEB_SCRAPING). The final score "
            "is `default_score + 5 x number of offensive risks`, capped at 100. "
            "An IP without offensive risk keeps its current score."
        ),
        default=70,
        ge=0,
        le=100,
    )
    fetch_tag_metadata: bool = Field(
        description=(
            "Fetch the Spur metadata of the services seen on the IP (tunnel operators, "
            "client proxies, AI operators) to describe their infrastructures: categories, "
            "protocols, no-log policy, metrics... Each distinct service costs one more "
            "query of the Context API quota, cached for 24 hours."
        ),
        default=False,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """
    Override `BaseInternalEnrichmentConnectorSettings` to include `InternalEnrichmentConnectorConfig` and `SpurConfig`.
    """

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    spur: SpurConfig = Field(default_factory=SpurConfig)
