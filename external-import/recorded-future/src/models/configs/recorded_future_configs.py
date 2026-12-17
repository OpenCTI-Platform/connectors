from typing import Annotated, Literal, Optional

from connectors_sdk import ListFromString
from models.configs.base_settings import ConfigBaseSettings
from pydantic import (
    Field,
    PositiveInt,
    SecretStr,
    field_validator,
)

# Recorded Future risk score, from 0 to 100
RiskScore = Annotated[int, Field(ge=0, le=100)]


class _ConfigLoaderRecordedFuture(ConfigBaseSettings):
    """Interface for loading Recorded Future dedicated configuration."""

    # Core RF configuration
    token: SecretStr = Field(
        description="Recorded Future API token for authentication.",
    )
    initial_lookback: PositiveInt = Field(
        default=240,
        description=(
            "Initial lookback period in hours when first running the connector "
            "(alerts and analyst notes)."
        ),
    )
    tlp: Literal["clear", "white", "green", "amber", "amber+strict", "red"] = Field(
        default="amber+strict",
        description="Default Traffic Light Protocol (TLP) marking for imported data.",
    )

    @field_validator("tlp", mode="before")
    @classmethod
    def validate_tlp_lowercase(cls, v: str) -> str:
        """Convert TLP value to lowercase."""
        return v.lower()

    interval: PositiveInt = Field(
        default=1,
        description="Polling interval in hours for fetching Recorded Future data.",
    )

    # Analyst Notes configuration
    pull_analyst_notes: bool = Field(
        default=True,
        description="Whether to import Recorded Future analyst notes.",
    )
    last_published_notes: PositiveInt = Field(
        default=24,
        deprecated=True,
        description=(
            "Deprecated, ignored: analyst notes are now fetched from the most recent "
            "published date already imported."
        ),
    )
    topic: Optional[ListFromString] = Field(
        default=[
            "VTrvnW",
            "g1KBGI",
            "ZjnoP0",
            "aDKkpk",
            "TXSFt5",
            "UrMRnT",
            "TXSFt3",
            "wJv-Gk",
        ],
        description=(
            "Comma-separated list of topic IDs to filter analyst notes. "
            "Examples: VTrvnW (Yara Rule), g1KBGI (Sigma Rule), ZjnoP0 (Snort Rule), "
            "aDKkpk (TTP Instance), TXSFt5 (Validated Intelligence Event), "
            "UrMRnT (Informational), TXSFt3 (Threat Lead), "
            "wJv-Gk (Vulnerability Intelligence)."
        ),
    )
    insikt_only: bool = Field(
        default=True,
        description="Whether to import only Insikt notes (Recorded Future's analyst reports).",
    )
    pull_signatures: bool = Field(
        default=False,
        description="Whether to import detection signatures (Yara/Snort/Sigma rules) from analyst notes.",
    )
    person_to_ta: bool = Field(
        default=False,
        alias="person_to_TA",
        description="Whether to convert Person entities to Threat Actor entities.",
    )
    ta_to_intrusion_set: bool = Field(
        default=False,
        description="Whether to map Threat Actor entities to Intrusion Set instead of Threat Actor.",
    )

    @field_validator("ta_to_intrusion_set", mode="before")
    @classmethod
    def validate_ta_to_intrusion_set(cls, v: str | bool) -> bool:
        """Convert ta_to_intrusion_set value to bool."""
        if isinstance(v, bool):
            return v
        elif isinstance(v, str) and v.strip().lower() != "false":
            return True
        else:
            return False

    risk_as_score: bool = Field(
        default=True,
        description="Whether to import risk scores as confidence scores in OpenCTI.",
    )
    risk_threshold: Optional[RiskScore] = Field(
        default=60,
        description=(
            "Minimum risk score (0-100) for the indicators (IP address, domain, URL, hash) "
            "found in analyst notes. Indicators with a lower risk score, or without any risk score, "
            "are not imported. Set to 0 to disable this filtering and import all indicators. "
            "Only applies to analyst notes: risk lists use `risk_list_threshold`."
        ),
    )
    analyst_notes_guess_relationships: bool = Field(
        default=False,
        description="Enable or disable the automatic guessing of relationships between entities when processing analyst notes.",
    )
    analyst_notes_include_context_entities: bool = Field(
        default=False,
        description=(
            "Whether to also import the context entities of analyst notes, "
            "i.e. entities referenced in the note's context but not tagged as primary. "
            "Disabled by default as they can add a lot of noise and false positives."
        ),
    )

    analyst_notes_extract_iocs_from_text: bool = Field(
        default=False,
        description=(
            "Whether to also extract the IOCs (URLs, IPv4 addresses, domains, hashes) "
            "found in the text of analyst notes, when Recorded Future does not tag them "
            "as note entities. Disabled by default as the extraction is regex based and "
            "can add false positives. The extracted IOCs go through the risk threshold: "
            "keep it above 0 to filter the noise (file names, documentation links)."
        ),
    )

    # Risk List configuration
    pull_risk_list: bool = Field(
        default=False,
        description="Whether to import Recorded Future risk lists.",
    )
    riskrules_as_label: bool = Field(
        default=False,
        description="Whether to import risk rules as labels in OpenCTI.",
    )
    risk_list_threshold: Optional[RiskScore] = Field(
        default=70,
        description=(
            "Minimum risk score (0-100) for importing risk list entities. "
            "Applies to every risk list without a threshold of its own "
            "(`risk_list_threshold_<list>`). Set to 0 to import all entities."
        ),
    )
    risk_list_threshold_ip: Optional[RiskScore] = Field(
        default=None,
        description=(
            "Minimum risk score (0-100) for the IP address risk list. "
            "Overrides `risk_list_threshold` for this list when set."
        ),
    )
    risk_list_threshold_domain: Optional[RiskScore] = Field(
        default=None,
        description=(
            "Minimum risk score (0-100) for the domain risk list. "
            "Overrides `risk_list_threshold` for this list when set."
        ),
    )
    risk_list_threshold_url: Optional[RiskScore] = Field(
        default=None,
        description=(
            "Minimum risk score (0-100) for the URL risk list. "
            "Overrides `risk_list_threshold` for this list when set."
        ),
    )
    risk_list_threshold_hash: Optional[RiskScore] = Field(
        default=None,
        description=(
            "Minimum risk score (0-100) for the hash risk list. "
            "Overrides `risk_list_threshold` for this list when set."
        ),
    )
    risk_list_threshold_vulnerability: Optional[RiskScore] = Field(
        default=None,
        description=(
            "Minimum risk score (0-100) for the vulnerability risk list. "
            "Overrides `risk_list_threshold` for this list when set."
        ),
    )
    risklist_related_entities: Optional[ListFromString] = Field(
        default=["Malware", "Hash", "URL", "Threat Actor", "MitreAttackIdentifier"],
        description=(
            "Comma-separated list of entity types to import from risk lists. "
            "Available choices: Malware, Hash, URL, Threat Actor, MitreAttackIdentifier."
        ),
    )

    # Threat Maps configuration
    pull_threat_maps: bool = Field(
        default=False,
        description="Whether to import Threat Actors and Malware from Recorded Future threat maps.",
    )
    threat_maps_links_sources: ListFromString = Field(
        default=["insikt"],
        description=(
            "Limits the search based on the source type: technical links, links from Insikt notes or both. "
            "Leave an empty string or add 'technical,insikt' to fetch all. "
            "Allowed: technical or insikt."
        ),
    )

    @field_validator("threat_maps_links_sources", mode="before")
    @classmethod
    def validate_threat_maps_links_sources(cls, v: str | list[str]) -> list:
        """Check threat_maps_links_sources value."""
        if isinstance(v, str):
            v = [
                stripped
                for string in v.split(",")
                if (stripped := string.strip())
                and stripped not in frozenset({'""', "''"})
            ]

        for value in v:
            if value not in ["technical", "insikt"]:
                raise ValueError(
                    f"Invalid value for threat_maps_links_sources: {value}. "
                    f"Allowed values: 'technical', 'insikt'."
                )
        return v


class _ConfigLoaderAlert(ConfigBaseSettings):
    """Interface for loading Alert configuration."""

    enable: bool = Field(
        default=False,
        description="Whether to enable fetching Recorded Future alerts.",
    )
    default_opencti_severity: Literal["low", "medium", "high", "critical"] = Field(
        default="low",
        description="Default severity level for alerts imported into OpenCTI.",
    )
    priority_alerts_only: bool = Field(
        default=False,
        description="Whether to import only high-priority alerts.",
    )


class _ConfigLoaderPlaybookAlert(ConfigBaseSettings):
    """Interface for loading Playbook Alert configuration."""

    enable: bool = Field(
        default=False,
        description="Whether to enable fetching Recorded Future playbook alerts.",
    )
    categories: Optional[ListFromString] = Field(
        default=["domain_abuse", "identity_novel_exposures", "code_repo_leakage"],
        description=(
            "Comma-separated list of Playbook Alert categories to import. Leave blank to fetch all categories available to your licence."
            "Supported values: 'domain_abuse', 'identity_novel_exposures', 'code_repo_leakage'."
        ),
    )
    severity_threshold_domain_abuse: Literal["Informational", "Moderate", "High"] = (
        Field(
            default="Informational",
            description="Minimum severity threshold for domain abuse playbook alerts.",
        )
    )
    severity_threshold_identity_novel_exposures: Literal[
        "Informational", "Moderate", "High"
    ] = Field(
        default="Informational",
        description="Minimum severity threshold for identity novel exposures playbook alerts.",
    )
    severity_threshold_code_repo_leakage: Literal[
        "Informational", "Moderate", "High"
    ] = Field(
        default="Informational",
        description="Minimum severity threshold for code repository leakage playbook alerts.",
    )
    severity_threshold_cyber_vulnerability: Literal[
        "Informational", "Moderate", "High"
    ] = Field(
        default="Informational",
        description="Minimum severity threshold for cyber vulnerabilities playbook alerts.",
    )
    debug: bool = Field(
        default=False,
        description="Whether to enable debug logging for playbook alerts.",
    )
