"""Connector configuration models.

The `recorded_future_risk_lists` fields keep the names of the matching
`recorded_future` fields of the legacy `recorded-future` connector
(`RECORDED_FUTURE_TLP` becomes `RECORDED_FUTURE_RISK_LISTS_TLP`...).
"""

from datetime import timedelta
from enum import StrEnum
from typing import Annotated

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from connectors_sdk.settings.annotated_types import parse_comma_separated_list
from pydantic import BeforeValidator, Field, SecretStr


class RiskList(StrEnum):
    """Recorded Future risk lists the connector can import."""

    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    VULNERABILITY = "vulnerability"


class RelatedEntityType(StrEnum):
    """Recorded Future entity types imported from the `Links` column."""

    MALWARE = "Malware"
    THREAT_ACTOR = "Threat Actor"
    MITRE_ATTACK_IDENTIFIER = "MitreAttackIdentifier"
    # Accepted so the legacy default value still validates, but not imported
    HASH = "Hash"
    URL = "URL"


UNSUPPORTED_RELATED_ENTITY_TYPES = {RelatedEntityType.HASH, RelatedEntityType.URL}


def _empty_to_none(value: object) -> object:
    """Read an empty environment variable as "not set"."""
    return None if value == "" else value


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Connector-level configuration, with this connector's defaults."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="5d4b0ebc-0c3f-4f0e-9c5f-6a8f1b6f0e3a",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Recorded Future Risk Lists",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=[
            "indicator",
            "ipv4-addr",
            "ipv6-addr",
            "domain-name",
            "url",
            "stixfile",
            "vulnerability",
        ],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration (e.g. `PT6H` for six hours). "
        "A risk list whose file did not change since the last run is skipped.",
        default=timedelta(hours=6),
    )


class RecordedFutureConfig(BaseConfigModel):
    """Configuration specific to the Recorded Future risk lists."""

    token: SecretStr = Field(
        description="Recorded Future API token (`X-RFToken`).",
        min_length=1,
    )
    tlp: TLPLevel = Field(
        description="TLP marking applied to every imported object.",
        default=TLPLevel.AMBER_STRICT,
    )
    risk_lists: Annotated[
        list[RiskList], BeforeValidator(parse_comma_separated_list)
    ] = Field(
        description="Comma-separated risk lists to import. "
        "Available: ip, domain, url, hash, vulnerability.",
        default=list(RiskList),
    )
    risk_list_threshold: Annotated[int | None, BeforeValidator(_empty_to_none)] = Field(
        description="Minimum risk score (0-100) of an imported entry. "
        "Leave empty to import every entry.",
        default=70,
        ge=0,
        le=100,
    )
    riskrules_as_label: bool = Field(
        description="Add the triggered risk rules as labels.",
        default=False,
    )
    risklist_as_label: bool = Field(
        description="Add the name of the risk list as a label, "
        "for example `risk-list:ip`.",
        default=False,
    )
    risklist_related_entities: Annotated[
        list[RelatedEntityType], BeforeValidator(parse_comma_separated_list)
    ] = Field(
        description="Comma-separated related entity types to import. "
        "Available: Malware, Threat Actor, MitreAttackIdentifier. "
        "Hash and URL, accepted by the `recorded-future` connector, are ignored.",
        default=[
            RelatedEntityType.MALWARE,
            RelatedEntityType.THREAT_ACTOR,
            RelatedEntityType.MITRE_ATTACK_IDENTIFIER,
        ],
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All the configuration the connector needs."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    recorded_future_risk_lists: RecordedFutureConfig = Field(
        default_factory=RecordedFutureConfig,
    )
