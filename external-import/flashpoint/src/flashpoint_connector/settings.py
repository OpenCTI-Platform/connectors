"""Flashpoint connector settings."""

from datetime import timedelta
from typing import Annotated, Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    DeprecatedField,
    ListFromString,
)
from connectors_sdk.settings.annotated_types import parse_comma_separated_list
from flashpoint_connector.indicator_filter import IndicatorType, Verdict
from pydantic import AfterValidator, BeforeValidator, Field, SecretStr


def _parse_indicator_types(value: str | list[str]) -> list[str]:
    """Split a comma-separated list of indicator types, ignoring case."""
    return [item.lower() for item in parse_comma_separated_list(value)]


IndicatorTypeList = Annotated[
    list[IndicatorType], BeforeValidator(_parse_indicator_types)
]


def _parse_verdict(value: str | None) -> str | None:
    """Read a verdict ignoring case. An empty value means no verdict."""
    if isinstance(value, str):
        return value.strip().lower() or None
    return value


VerdictSetting = Annotated[Verdict | None, BeforeValidator(_parse_verdict)]


def _parse_max_age(value: str | timedelta | None) -> str | timedelta | None:
    """Read an empty value as no maximum age."""
    if isinstance(value, str):
        return value.strip() or None
    return value


def _check_max_age_is_positive(value: timedelta | None) -> timedelta | None:
    """Reject a zero or negative maximum age, which would skip every indicator."""
    if value is not None and value <= timedelta(0):
        raise ValueError("The maximum age must be a positive duration.")
    return value


MaxAgeSetting = Annotated[
    timedelta | None,
    BeforeValidator(_parse_max_age),
    AfterValidator(_check_max_age_is_positive),
]


class FlashpointConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Flashpoint connector."""

    id: str = Field(
        default="flashpoint--31419f2c-4239-4584-92fb-016b963ef01c",
        description="A UUID v4 to identify the connector in OpenCTI.",
    )
    name: str = Field(default="Flashpoint", description="The name of the connector.")
    scope: ListFromString = Field(
        description="The scope of the connector, e.g. 'flashpoint'.",
        default=["flashpoint"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(hours=1),
    )


def _minutes_to_duration_period(minutes: int | str | None) -> timedelta:
    """Convert the deprecated `flashpoint.interval` (minutes) to a duration period.

    Raises:
        ValueError: When the interval is null, so that the settings validation
            fails with a `ConfigValidationError`.
    """
    if minutes is None:
        raise ValueError("flashpoint.interval must be a number of minutes")
    return timedelta(minutes=int(minutes))


class FlashpointConfig(BaseConfigModel):
    """Settings specific to the Flashpoint connector."""

    api_key: SecretStr = Field(description="The API key to connect to Flashpoint.")
    import_start_date: DatetimeFromIsoString = Field(
        description="The date from which to start importing data, as an ISO-8601 datetime (e.g. '2025-01-01T00:00:00Z') or duration relative to now (e.g. 'P30D' for 30 days ago).",
        default="P30D",  # 30 days ago, resolved at runtime
        validate_default=True,
    )
    import_reports: bool = Field(
        description="Whether to import reports from Flashpoint or not.",
        default=True,
    )
    guess_relationships_from_reports: bool = Field(
        description="Whether to guess relationships between entities or not.",
        default=False,
    )
    import_indicators: bool = Field(
        description="Whether to import indicators of compromise (IoCs) or not.",
        default=True,
    )
    import_extracted_config_domains_urls: bool = Field(
        description=(
            "Whether to create Domain-Name and URL observables from the network "
            "endpoints of extracted malware configurations. Disabled by default: "
            "these lists can mix real C2 servers with legitimate domains "
            "(false positives)."
        ),
        default=False,
    )
    import_indicator_attack_patterns: bool = Field(
        description=(
            "Whether to import the MITRE ATT&CK techniques Flashpoint attaches "
            "to indicators. They are the technique profile of the malware family "
            "(or actor) of the indicator, so they are imported as Malware / "
            "Intrusion-Set uses Attack-Pattern, never linked to the indicator "
            "itself."
        ),
        default=True,
    )
    import_alerts: bool = Field(
        description="Whether to import alert data from Flashpoint or not.",
        default=True,
    )
    alert_create_related_entities: bool = Field(
        description="Whether to create alert related Channel entity and Media-Content observable or not.",
        default=False,
    )
    import_communities: bool = Field(
        description="Whether to import community data or not.",
        default=False,
    )
    communities_queries: ListFromString = Field(
        description="List of community queries to execute.",
        default=["cybersecurity", "cyberattack"],
    )
    import_ccm_alerts: bool = Field(
        description="Whether to import Compromised Credentials Monitoring alerts or not.",
        default=False,
    )
    fresh_ccm_alerts_only: bool = Field(
        description="Whether to import only fresh Compromised Credentials Monitoring alerts or all of them.",
        default=True,
    )
    indicator_tlp: Literal[
        "TLP:CLEAR",
        "TLP:GREEN",
        "TLP:AMBER",
        "TLP:AMBER+STRICT",
        "TLP:RED",
    ] = Field(
        description="TLP marking applied to imported indicators.",
        default="TLP:GREEN",
    )
    indicator_exclude_types: IndicatorTypeList = Field(
        description=(
            "Indicator types to skip, as a comma-separated list: ipv4, ipv6, "
            "domain, url, email, file, asn, text, extracted_config. Each type "
            "also covers its API aliases (e.g. 'file' covers md5, sha1 and "
            "sha256 indicators). Also applies to related IoCs. Empty by "
            "default: no indicator is skipped."
        ),
        default=[],
    )
    indicator_import_related_iocs: bool = Field(
        description=(
            "Whether to import the related IoCs of indicators (with a "
            "related-to relationship to the indicator) or not."
        ),
        default=True,
    )
    indicator_min_verdict: VerdictSetting = Field(
        description=(
            "Skip indicators below this Flashpoint verdict: informational, "
            "suspicious or malicious. Indicators without a verdict are skipped "
            "too, unless FLASHPOINT_INDICATOR_KEEP_NO_VERDICT is true. Does not apply "
            "to extracted_config indicators. Not set by default: no indicator "
            "is skipped for its verdict."
        ),
        default=None,
    )
    indicator_keep_no_verdict: bool = Field(
        description=(
            "Whether to keep indicators without a verdict when "
            "FLASHPOINT_INDICATOR_MIN_VERDICT is set. No effect otherwise."
        ),
        default=False,
    )
    indicator_max_age: MaxAgeSetting = Field(
        description=(
            "Skip indicators last seen longer ago than this ISO-8601 duration "
            "(e.g. 'P90D' for 90 days). The date is 'last_seen_at', or the "
            "date of the latest sighting when it is missing. Indicators "
            "without a date are kept. Not set by default: no indicator is "
            "skipped for its age."
        ),
        default=None,
    )
    indicator_require_attribution: bool = Field(
        description=(
            "Whether to keep only indicators with at least one 'malware:' or "
            "'actor:' tag on their sightings, i.e. attributed to a malware "
            "family or a threat actor."
        ),
        default=False,
    )

    interval: int | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_DURATION_PERIOD' in the 'connector' section instead.",
        description="The period of time to await between two runs of the connector, in minutes.",
        new_namespace="connector",
        new_namespaced_var="duration_period",
        new_value_factory=_minutes_to_duration_period,
    )


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """Settings of the Flashpoint connector."""

    connector: FlashpointConnectorConfig = Field(
        default_factory=FlashpointConnectorConfig
    )
    flashpoint: FlashpointConfig = Field(default_factory=FlashpointConfig)
