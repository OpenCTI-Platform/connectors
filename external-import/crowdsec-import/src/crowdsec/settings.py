"""OpenCTI CrowdSec import connector settings module."""

import re
from datetime import timedelta
from typing import Annotated, Any, Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    ListFromString,
)
from pydantic import AfterValidator, BeforeValidator, Field, SecretStr


def _strip_quotes(value: Any) -> Any:
    """Remove the quotes of a string, as the legacy configuration loader did."""
    return re.sub(r"[\"']", "", value) if isinstance(value, str) else value


def _strip_quotes_upper(value: Any) -> Any:
    """Remove the quotes and upper-case (`check_max_tlp` was case-insensitive)."""
    value = _strip_quotes(value)
    return value.upper() if isinstance(value, str) else value


def _strip_quotes_lower(value: Any) -> Any:
    """Remove the quotes and lower-case (the TLP level was lower-cased)."""
    value = _strip_quotes(value)
    return value.lower() if isinstance(value, str) else value


def _strip_quotes_in_items(values: list[str]) -> list[str]:
    """Remove the quotes of each item (after `ListFromString`, to keep JSON arrays)."""
    return [_strip_quotes(value) for value in values]


HexColor = Annotated[str, BeforeValidator(_strip_quotes)]


class CrowdSecImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the CrowdSec import connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="973ab06d-e231-4bdf-86e4-52f0d658d963",
    )
    name: str = Field(
        description="The name of the connector.",
        default="CrowdSec Import",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, e.g. the types of observables imported.",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(hours=24),
    )


class CrowdSecConfig(BaseConfigModel):
    """Settings specific to the CrowdSec import connector."""

    key: Annotated[SecretStr, BeforeValidator(_strip_quotes)] = Field(
        description="The CrowdSec CTI API key."
    )
    enrichment_threshold_per_import: int = Field(
        description="Maximum number of IP addresses to enrich in one import.",
        default=2000,
        ge=1,
    )
    max_tlp: Annotated[
        Literal[
            "TLP:CLEAR",
            "TLP:WHITE",
            "TLP:GREEN",
            "TLP:AMBER",
            "TLP:AMBER+STRICT",
            "TLP:RED",
        ],
        BeforeValidator(_strip_quotes_upper),
    ] = Field(
        description=(
            "Do not send any data to CrowdSec if the TLP of the observable is greater than this. "
            "Allowed values: TLP:CLEAR, TLP:WHITE, TLP:GREEN, TLP:AMBER, TLP:AMBER+STRICT, TLP:RED."
        ),
        default="TLP:AMBER",
    )
    tlp_level: Annotated[
        Literal["clear", "white", "green", "amber", "amber+strict", "red"],
        BeforeValidator(_strip_quotes_lower),
    ] = Field(
        description=(
            "TLP of the created STIX objects. "
            "Allowed values: clear, white, green, amber, amber+strict, red."
        ),
        default="amber",
    )
    create_note: bool = Field(
        description="Enable/disable the creation of a note in the observable for each enrichment.",
        default=True,
    )
    create_sighting: bool = Field(
        description="Enable/disable the creation of a sighting of the observable related to the CrowdSec organization.",
        default=True,
    )
    vulnerability_create_from_cve: bool = Field(
        description="Create vulnerabilities from CVEs.",
        default=True,
    )
    min_delay_between_enrichments: int = Field(
        description="Minimum delay (in seconds) between two CrowdSec enrichments.",
        default=86400,
        ge=0,
    )
    last_enrichment_date_in_description: bool = Field(
        description="Enable/disable saving the last CrowdSec enrichment date in the observable description.",
        default=True,
    )
    create_targeted_countries_sightings: bool = Field(
        description="Enable/disable the creation of a sighting of the observable related to a targeted country.",
        default=False,
    )
    indicator_create_from: Annotated[
        ListFromString, AfterValidator(_strip_quotes_in_items)
    ] = Field(
        description="Reputations to create indicators from (malicious, suspicious, known, safe).",
        default=["malicious", "suspicious", "known"],
    )
    attack_pattern_create_from_mitre: bool = Field(
        description="Create attack patterns from MITRE techniques.",
        default=True,
    )
    import_query_since: int = Field(
        description="Look-back window in hours: only the CrowdSec data of the last N hours is fetched.",
        default=24,
        ge=1,
    )
    import_query: str = Field(
        description="Lucene query to filter the CrowdSec data to import.",
        default='behaviors.label:"SSH Bruteforce"',
    )
    labels_scenario_name: bool = Field(
        description="Enable/disable labels based on the CTI scenario name.",
        default=True,
    )
    labels_scenario_label: bool = Field(
        description="Enable/disable labels based on the CTI scenario label.",
        default=False,
    )
    labels_scenario_color: HexColor = Field(
        description="Hex color of the scenario based labels, e.g. #FF0000.",
        default="#2E2A14",
    )
    labels_cve: bool = Field(
        description="Enable/disable labels based on the CTI CVE name.",
        default=True,
    )
    labels_cve_color: HexColor = Field(
        description="Hex color of the CVE based labels, e.g. #FF0000.",
        default="#800080",
    )
    labels_behavior: bool = Field(
        description="Enable/disable labels based on the CTI behavior.",
        default=False,
    )
    labels_behavior_color: HexColor = Field(
        description="Hex color of the behavior based labels, e.g. #FF0000.",
        default="#808000",
    )
    labels_mitre: bool = Field(
        description="Enable/disable labels based on the CTI MITRE technique.",
        default=True,
    )
    labels_mitre_color: HexColor = Field(
        description="Hex color of the MITRE technique based labels, e.g. #FF0000.",
        default="#000080",
    )
    labels_reputation: bool = Field(
        description="Enable/disable labels based on the CTI reputation.",
        default=True,
    )
    labels_reputation_malicious_color: HexColor = Field(
        description="Hex color of the malicious reputation label, e.g. #FF0000.",
        default="#FF0000",
    )
    labels_reputation_suspicious_color: HexColor = Field(
        description="Hex color of the suspicious reputation label, e.g. #FF0000.",
        default="#FFA500",
    )
    labels_reputation_safe_color: HexColor = Field(
        description="Hex color of the safe reputation label, e.g. #FF0000.",
        default="#00BFFF",
    )
    labels_reputation_known_color: HexColor = Field(
        description="Hex color of the known reputation label, e.g. #FF0000.",
        default="#808080",
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """Settings of the CrowdSec import connector."""

    connector: CrowdSecImportConnectorConfig = Field(
        default_factory=CrowdSecImportConnectorConfig
    )
    crowdsec: CrowdSecConfig = Field(default_factory=CrowdSecConfig)
