"""OpenCTI Tanium Intel connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class TaniumIntelConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the Tanium Intel connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="fc42265c-44d7-463e-b002-5a721ec3e95b",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Tanium Threat Response Intel",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["tanium"],
    )


class TaniumIntelConfig(BaseConfigModel):
    """Settings specific to the Tanium Intel connector."""

    url: str = Field(description="Tanium instance API URL.")
    url_console: str | None = Field(
        description="Tanium instance console URL.",
        default=None,
    )
    ssl_verify: bool = Field(
        description="Enable SSL certificate verification.",
        default=True,
    )
    token: SecretStr = Field(description="Tanium API token.")
    hashes_in_reputation: bool = Field(
        description="Put hashes in the Reputation shared service.",
        default=True,
    )
    no_hashes_in_intels: bool = Field(
        description="Do not insert hashes in intel documents.",
        default=True,
    )
    auto_ondemand_scan: bool = Field(
        description="Trigger a quick scan for each inserted intel.",
        default=True,
    )
    computer_groups: ListFromString = Field(
        description="Computer group IDs targeted by the auto quick scan (separated by ',').",
        default=["1"],
    )
    deploy_intel: bool = Field(
        description="Deploy the intel in Tanium.",
        default=True,
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the Tanium Intel connector."""

    connector: TaniumIntelConnectorConfig = Field(
        default_factory=TaniumIntelConnectorConfig
    )
    tanium_intel: TaniumIntelConfig = Field(default_factory=TaniumIntelConfig)
