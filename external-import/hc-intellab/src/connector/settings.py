"""Connector configuration.

Values come from environment variables or `config.yml`, validated by pydantic
at startup. See `config.yml.sample` and the README for every option.
"""

from datetime import timedelta
from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Options common to every `EXTERNAL_IMPORT` connector, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="ec39719b-4f1f-42d3-8190-f50619a089b7",
    )
    name: str = Field(
        description="The name of the connector.",
        default="HC IntelLab",
    )
    scope: ListFromString = Field(
        description="The scope of the connector e.g., the type of entities the connector imports.",
        default=[
            "Threat-Actor",
            "Intrusion-Set",
            "Malware",
            "Tool",
            "Infrastructure",
            "Identity",
            "Attack-Pattern",
            "Note",
            "Stix-Cyber-Observable",
        ],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration (e.g. `PT1H` for one hour)",
        default=timedelta(hours=1),
    )


class HcIntellabConfig(BaseConfigModel):
    """Options specific to the HC IntelLab connector."""

    api_url: HttpUrl = Field(
        description="The Data API URL shown in HC IntelLab, "
        "e.g. `https://kong.hellocyberlab.io/v1/data-api/<api-id>`. "
        "The Data API's format must be STIX 2.1."
    )
    export_key: SecretStr = Field(
        description="The Data API's auth code (sent in the `X-Export-Key` header)."
    )
    page_size: int = Field(
        description="Entities read per request (1 to 500).",
        default=100,
        ge=1,
        le=500,
    )
    full_sync_period: timedelta = Field(
        description="How often to read every entity again instead of only what changed, "
        "as an ISO 8601 duration. It catches anything an incremental sync could miss.",
        default=timedelta(days=7),
    )
    deletions: Literal["ignore", "revoke", "delete"] = Field(
        description="What to do in OpenCTI when an entity is deleted in HC IntelLab: "
        "`ignore` (keep it), `revoke` (mark it revoked) or `delete` (delete it).",
        default="ignore",
    )
    author_name: str = Field(
        description="Name of the organization set as author of the imported objects.",
        default="HC IntelLab",
    )
    tlp_level: TLPLevel = Field(
        description="TLP marking applied to the imported objects (not to MITRE ATT&CK objects).",
        default=TLPLevel.AMBER,
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """Every configuration object the connector needs."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    hc_intellab: HcIntellabConfig = Field(
        default_factory=HcIntellabConfig,
    )
