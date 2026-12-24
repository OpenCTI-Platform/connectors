"""OpenCTI Bambenek connector settings module."""

from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class BambenekConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Bambenek connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="7c9dbe5c-9183-4b41-a8eb-e14a464c6ff9",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Bambenek",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["ipv4-addr", "ipv6-addr", "domain", "indicator"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(hours=1),
    )


class BambenekConfig(BaseConfigModel):
    """Settings specific to the Bambenek connector."""

    username: str = Field(
        description="Username of the Bambenek feed account (must not be empty).",
        min_length=1,
    )
    password: SecretStr = Field(
        description="Password of the Bambenek feed account (must not be empty).",
        min_length=1,
    )
    collections: ListFromString = Field(
        description="Collections to fetch. Supported values: c2_dga, "
        "c2_dga_high_conf, c2_domain, c2_domain_highconf, c2_ip, c2_ip_highconf.",
        default=[
            "c2_dga",
            "c2_dga_high_conf",
            "c2_domain",
            "c2_domain_highconf",
            "c2_ip",
            "c2_ip_highconf",
        ],
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """Settings of the Bambenek connector."""

    connector: BambenekConnectorConfig = Field(default_factory=BambenekConnectorConfig)
    bambenek: BambenekConfig = Field(default_factory=BambenekConfig)
