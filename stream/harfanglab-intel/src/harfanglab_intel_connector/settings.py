"""OpenCTI HarfangLab Intel connector settings module."""

from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class HarfanglabIntelConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the HarfangLab Intel connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="b34811b3-8c57-4bfd-84fd-f87740340fb7",
    )
    name: str = Field(
        description="The name of the connector.",
        default="HarfangLab Intel",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["harfanglab"],
    )


class HarfanglabIntelConfig(BaseConfigModel):
    """Settings specific to the HarfangLab Intel connector."""

    url: str = Field(description="The URL of the HarfangLab instance.")
    ssl_verify: bool = Field(
        description="Whether to verify the SSL certificate of the HarfangLab instance.",
        default=True,
    )
    token: SecretStr = Field(description="The HarfangLab API token.")
    source_list_name: str = Field(
        description="The name of the HarfangLab source list the rules are stored in.",
    )
    remove_indicator: bool = Field(
        description=(
            "Permanently delete (true) or only disable (false) the rules "
            "of the indicators removed from OpenCTI."
        ),
        default=False,
    )
    rule_maturity: Literal["stable", "testing"] = Field(
        description="The status given to the rules created in HarfangLab.",
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the HarfangLab Intel connector."""

    connector: HarfanglabIntelConnectorConfig = Field(
        default_factory=HarfanglabIntelConnectorConfig
    )
    harfanglab_intel: HarfanglabIntelConfig = Field(
        default_factory=HarfanglabIntelConfig
    )
