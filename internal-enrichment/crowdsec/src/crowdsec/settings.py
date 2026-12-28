# -*- coding: utf-8 -*-
"""CrowdSec internal enrichment connector settings."""

import re
from typing import Any, Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr, field_validator


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Override the `connector` section defaults for the CrowdSec connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="06b4f94c-83b1-4a92-aaad-b9537b001099",
    )
    name: str = Field(
        description="The name of the connector.",
        default="CrowdSec",
    )
    scope: ListFromString = Field(
        description="The scope of the connector (observable types to enrich).",
        default=["IPv4-Addr", "IPv6-Addr"],
    )
    update_existing_data: bool = Field(
        description="Update existing data in database during enrichment.",
        default=False,
    )


class CrowdSecConfig(BaseConfigModel):
    """Define the `crowdsec` section of the connector settings."""

    @field_validator("key", "indicator_create_from", mode="before")
    @classmethod
    def _remove_quotes(cls, value: Any) -> Any:
        """Drop literal quotes, as the legacy config did (quoted Compose values)."""
        return re.sub(r"[\"']", "", value) if isinstance(value, str) else value

    key: SecretStr = Field(description="CrowdSec CTI API key.")
    api_version: Literal["v2"] = Field(
        description="CrowdSec CTI API version (only 'v2' is supported).",
        default="v2",
    )
    max_tlp: str | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_MAX_TLP' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="max_tlp",
        description="Max TLP level of the observables to enrich.",
    )
    labels_scenario_name: bool = Field(
        description="Add scenario names as labels.",
        default=True,
    )
    labels_scenario_label: bool = Field(
        description="Add scenario labels as labels.",
        default=True,
    )
    labels_scenario_color: str = Field(
        description="Color of scenario labels.",
        default="#2E2A14",
    )
    labels_cve: bool = Field(
        description="Add CVE identifiers as labels.",
        default=False,
    )
    labels_cve_color: str = Field(
        description="Color of CVE labels.",
        default="#800080",
    )
    labels_mitre: bool = Field(
        description="Add MITRE technique identifiers as labels.",
        default=False,
    )
    labels_mitre_color: str = Field(
        description="Color of MITRE technique labels.",
        default="#000080",
    )
    labels_behavior: bool = Field(
        description="Add behavior names as labels.",
        default=False,
    )
    labels_behavior_color: str = Field(
        description="Color of behavior labels.",
        default="#808000",
    )
    labels_reputation: bool = Field(
        description="Add the reputation as label.",
        default=False,
    )
    labels_reputation_malicious_color: str = Field(
        description="Color of the malicious reputation label.",
        default="#FF0000",
    )
    labels_reputation_suspicious_color: str = Field(
        description="Color of the suspicious reputation label.",
        default="#FFA500",
    )
    labels_reputation_safe_color: str = Field(
        description="Color of the safe reputation label.",
        default="#00BFFF",
    )
    labels_reputation_known_color: str = Field(
        description="Color of the known reputation label.",
        default="#808080",
    )
    indicator_create_from: ListFromString = Field(
        description=(
            "Comma-separated list of reputations to create indicators from "
            "(malicious, suspicious, known, safe)."
        ),
        default=[],
    )
    attack_pattern_create_from_mitre: bool = Field(
        description="Create attack patterns from MITRE techniques.",
        default=False,
    )
    vulnerability_create_from_cve: bool = Field(
        description="Create vulnerabilities from CVEs.",
        default=True,
    )
    create_note: bool = Field(
        description="Create a note in the observable for each enrichment.",
        default=False,
    )
    create_sighting: bool = Field(
        description="Create a sighting for each enrichment.",
        default=True,
    )
    create_targeted_countries_sightings: bool = Field(
        description="Create a sighting for each targeted country.",
        default=True,
    )
    last_enrichment_date_in_description: bool = Field(
        description="Save the last enrichment date in the observable description.",
        default=True,
    )
    min_delay_between_enrichments: int = Field(
        description=(
            "Minimum delay between two CrowdSec enrichments of the same observable, "
            "in seconds (uses the last enrichment date saved in the description)."
        ),
        default=300,
        ge=0,
    )


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    """CrowdSec connector settings, loaded from env vars, `config.yml` or `.env`."""

    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    crowdsec: CrowdSecConfig = Field(default_factory=CrowdSecConfig)
