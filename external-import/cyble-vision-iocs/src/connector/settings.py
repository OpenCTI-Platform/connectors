"""Connector configuration.

Values come from environment variables or ``config.yml``. Environment
variables win. The Cyble-specific section is ``cyble_vision_iocs`` /
``CYBLE_VISION_IOCS_*``.
"""

from datetime import timedelta
from typing import Annotated, TypeVar, get_args

from connector.filter_values import (
    ConfidenceRating,
    CountryCode,
    Industry,
    IocType,
    Region,
)
from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from connectors_sdk.settings.annotated_types import parse_comma_separated_list
from pydantic import BeforeValidator, Field, HttpUrl, SecretStr, model_validator

_Item = TypeVar("_Item")

# A list read from a comma-separated string, a YAML list or a JSON array. With
# Literal items, the config schema lists the allowed values, which the OpenCTI
# deploy form shows as a multi-select.
ListOf = Annotated[list[_Item], BeforeValidator(parse_comma_separated_list)]


def _allowed(values) -> str:
    return ", ".join(get_args(values))


def _empty_as_none(value):
    # An empty environment variable arrives as "", which a duration rejects.
    if isinstance(value, str) and not value.strip():
        return None
    return value


OptionalDuration = Annotated[timedelta | None, BeforeValidator(_empty_as_none)]


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """OpenCTI-level options for this connector."""

    id: str = Field(
        description="Unique connector ID. Must differ from the Cyble Vision alerts connector ID.",
        default="a1087765-e3f1-45a2-9130-4e2edf238120",
    )
    name: str = Field(
        description="Display name in OpenCTI.",
        default="Cyble Vision IOCs",
    )
    scope: ListFromString = Field(
        description="Descriptive entity types this connector imports.",
        default=[
            "Indicator",
            "Domain-Name",
            "IPv4-Addr",
            "IPv6-Addr",
            "Url",
            "StixFile",
            "Email-Addr",
            "Cryptocurrency-Wallet",
            "Threat-Actor-Group",
            "Malware",
            "Country",
            "Region",
            "Sector",
        ],
    )
    duration_period: timedelta = Field(
        description="Wait time between runs, as an ISO-8601 duration.",
        default=timedelta(hours=1),
    )


class CybleVisionIocsConfig(BaseConfigModel):
    """Credentials and filters for the Cyble Vision IOC API."""

    api_base_url: HttpUrl = Field(
        description="Cyble Vision API base URL.",
        default="https://api.cyble.ai",
    )
    api_token: SecretStr = Field(
        description="Cyble Vision API bearer token.",
    )
    ioc_types: ListOf[IocType] = Field(
        description=f"IOC types to import (at least one). Allowed: {_allowed(IocType)}.",
        default=list(get_args(IocType)),
        min_length=1,
    )
    min_risk_score: int = Field(
        description="Lowest Cyble risk score to import (0-100).",
        default=70,
        ge=0,
        le=100,
    )
    max_risk_score: int = Field(
        description="Highest Cyble risk score to import (0-100).",
        default=100,
        ge=0,
        le=100,
    )
    confidence_ratings: ListOf[ConfidenceRating] = Field(
        description=f"Cyble confidence ratings to import. Empty means all. Allowed: {_allowed(ConfidenceRating)}.",
        default=[],
    )
    regions: ListOf[Region] = Field(
        description=f"Only import IOCs targeting these regions. Empty means all. Allowed: {_allowed(Region)}.",
        default=[],
    )
    industries: ListOf[Industry] = Field(
        description=f"Only import IOCs targeting these industries. Empty means all. Allowed: {_allowed(Industry)}.",
        default=[],
    )
    country_codes: ListOf[CountryCode] = Field(
        description="Only import IOCs targeting these countries, as two-letter ISO codes (for example IN, US, GB). Empty means all.",
        default=[],
    )
    threat_actors: ListFromString = Field(
        description="Only import IOCs related to these threat actors. Values must match Cyble Vision exactly. Empty means all.",
        default=[],
    )
    malware: ListFromString = Field(
        description="Only import IOCs related to these malware families. Values must match Cyble Vision exactly. Empty means all.",
        default=[],
    )
    behaviour_tags: ListFromString = Field(
        description="Only import IOCs with these behaviour tags. Values must match Cyble Vision exactly. Empty means all.",
        default=[],
    )
    import_since: DatetimeFromIsoString = Field(
        description="Lookback on the first run. Absolute ISO datetime or relative duration such as P1D.",
        default="P1D",
    )
    window_size: timedelta = Field(
        description="Each run fetches IOCs in time slices of this size, as an ISO-8601 duration. Progress is kept after each slice.",
        default=timedelta(hours=1),
        gt=timedelta(0),
    )
    indicator_validity: OptionalDuration = Field(
        description="Indicators expire this long after Cyble last saw the IOC, as an ISO-8601 duration. Leave empty for no expiry.",
        default=timedelta(days=30),
    )
    create_observables: bool = Field(
        description="Create an observable for each IOC, linked to its indicator.",
        default=True,
    )
    fetch_profiles: bool = Field(
        description="Look up each threat actor's and malware's Cyble Vision profile (description, aliases, targets) once per run.",
        default=True,
    )
    profile_api_url: HttpUrl = Field(
        description="Base URL of the Cyble Vision threat actor and malware profile API.",
        default="https://bifrost.cyble.ai",
    )
    tlp_level: TLPLevel = Field(
        description="TLP marking applied to every imported object.",
        default=TLPLevel.AMBER,
    )

    @model_validator(mode="after")
    def _check_risk_range(self) -> "CybleVisionIocsConfig":
        if self.min_risk_score > self.max_risk_score:
            raise ValueError("min_risk_score must not be greater than max_risk_score")
        return self


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All configuration sections this connector needs."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    cyble_vision_iocs: CybleVisionIocsConfig = Field(
        default_factory=CybleVisionIocsConfig
    )
