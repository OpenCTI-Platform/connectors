"""ThreatMon connector configuration.

Every option is read from environment variables (``OPENCTI_*``,
``CONNECTOR_*``, ``THREATMON_*``) or from ``config.yml`` and validated at
startup, so an invalid value stops the connector with a clear message
instead of failing in the middle of a run.
"""

from datetime import timedelta
from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr, model_validator


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Connector-level options, with ThreatMon defaults."""

    id: str = Field(
        description="The unique identifier of the connector (a UUIDv4).",
        default="b71753ab-53dd-4033-9920-519bfb5c5a68",
    )
    name: str = Field(
        description="The name of the connector.",
        default="ThreatMon",
    )
    scope: ListFromString = Field(
        description="The scope of the connector (the entity types it imports).",
        default=[
            "Indicator",
            "IPv4-Addr",
            "IPv6-Addr",
            "Domain-Name",
            "Url",
            "StixFile",
            "Cryptocurrency-Wallet",
            "Email-Addr",
            "Country",
            "Incident",
            "Case-Incident",
        ],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration (e.g. `PT1H` for one hour).",
        default=timedelta(hours=1),
    )


class ThreatMonConfig(BaseConfigModel):
    """Options specific to the ThreatMon connector."""

    # --- IOC feed (TAXII 2.1) ---
    taxii_url: HttpUrl = Field(
        description="The ThreatMon TAXII 2.1 API root.",
        default=HttpUrl("https://ioc.threatmonit.io/taxii/"),
    )
    ioc_api_key: SecretStr | None = Field(
        description="The ThreatMon IOC/Feed API Key (ThreatMon dashboard, "
        "Settings > Integrations > Settings). Enables the IOC import.",
        default=None,
    )
    taxii_username: str = Field(
        description="The TAXII username. ThreatMon does not require one.",
        default="",
    )
    collections: ListFromString = Field(
        description="The TAXII collections to import, by title or ID. "
        "Empty means every ThreatMon collection (recommended: the collections "
        "are not subsets of each other).",
        default=[],
    )
    import_from: DatetimeFromIsoString = Field(
        description="How far back the first run reads the feed, as an ISO 8601 "
        "duration (e.g. `P1D` for one day). Later runs resume from the "
        "connector state.",
        default="P1D",
    )
    lookback: timedelta = Field(
        description="Overlap re-read on every run, as an ISO 8601 duration. It "
        "covers indicators that the server publishes with a late or early date.",
        default=timedelta(hours=3),
    )
    max_pages_per_run: int = Field(
        description="Maximum number of TAXII pages (500 objects each) read in one "
        "run. The next run continues where this one stopped.",
        default=200,
        ge=1,
    )
    min_score: int = Field(
        description="Indicators with a lower ThreatMon score (0-100) are skipped.",
        default=0,
        ge=0,
        le=100,
    )
    create_observables: bool = Field(
        description="Create an observable for each indicator, with the ThreatMon "
        "score, labels and description, linked with a `based-on` relationship.",
        default=True,
    )
    create_locations: bool = Field(
        description="Link IP observables to their country (`located-at`).",
        default=True,
    )
    tlp_level: TLPLevel | None = Field(
        description="TLP marking applied to every imported object. Empty keeps the "
        "marking that ThreatMon publishes with each indicator.",
        default=None,
    )

    # --- Alarms (External API) ---
    external_api_url: HttpUrl = Field(
        description="The ThreatMon External API base URL (without `/v1`).",
        default=HttpUrl("https://external.threatmonit.io/api/threatmon/external"),
    )
    external_api_key: SecretStr | None = Field(
        description="The ThreatMon External API Key (ThreatMon dashboard, Settings > "
        "Integrations > Settings). Enables the alarm import.",
        default=None,
    )
    customer_name: str = Field(
        description="MSSP accounts only: the sub company whose alarms are imported "
        "(exactly as in the ThreatMon dashboard, case-sensitive).",
        default="",
    )
    alarms_import_from: DatetimeFromIsoString = Field(
        description="How far back the first run reads the alarms (changed since), as "
        "an ISO 8601 duration.",
        default="P7D",
    )
    alarms_lookback: timedelta = Field(
        description="Overlap re-read on every run, as an ISO 8601 duration. ThreatMon "
        "indexes alarm changes a few minutes late, and not in order.",
        default=timedelta(minutes=30),
    )
    alarms_max_pages_per_run: int = Field(
        description="Maximum number of alarm pages (10 alarms each) read in one run.",
        default=100,
        ge=1,
    )
    alarms_min_severity: Literal["information", "low", "medium", "high", "critical"] = (
        Field(
            description="Alarms with a lower severity are not imported.",
            default="information",
        )
    )
    alarms_categories: ListFromString = Field(
        description="Only import alarms of these categories or sub categories "
        "(e.g. `Dark Web Intelligence,Phishing Monitoring`). Empty imports all.",
        default=[],
    )
    alarms_statuses: ListFromString = Field(
        description="Only import alarms with these ThreatMon statuses (e.g. "
        "`Open,In Progress`). Empty imports all.",
        default=[],
    )
    alarms_as: Literal["incident", "case"] = Field(
        description="Create each alarm as an `incident` or as a `case` (Case-Incident).",
        default="incident",
    )
    alarms_tlp_level: TLPLevel = Field(
        description="TLP marking of the alarms and their observables.",
        default=TLPLevel.AMBER_STRICT,
    )
    alarms_max_observables: int = Field(
        description="Maximum number of observables linked to one alarm.",
        default=50,
        ge=0,
    )
    alarm_url: str = Field(
        description="Link to an alarm in the ThreatMon dashboard; `{alarm_code}` is "
        "replaced by the alarm code.",
        default="https://dashboard.threatmonit.io/alerts/dashboard?alertCode={alarm_code}",
    )

    @model_validator(mode="after")
    def _check_a_feed_is_enabled(self) -> "ThreatMonConfig":
        if not (_is_set(self.ioc_api_key) or _is_set(self.external_api_key)):
            raise ValueError(
                "Set THREATMON_IOC_API_KEY (IOC feed), THREATMON_EXTERNAL_API_KEY "
                "(alarms), or both."
            )
        if "{alarm_code}" not in self.alarm_url:
            raise ValueError("THREATMON_ALARM_URL must contain {alarm_code}.")
        return self

    @property
    def import_indicators(self) -> bool:
        """True when the IOC feed is enabled (an IOC/Feed API Key is set)."""
        return _is_set(self.ioc_api_key)

    @property
    def import_alarms(self) -> bool:
        """True when the alarm import is enabled (an External API Key is set)."""
        return _is_set(self.external_api_key)


def _is_set(secret: SecretStr | None) -> bool:
    return secret is not None and bool(secret.get_secret_value().strip())


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All the settings of the connector."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    threatmon: ThreatMonConfig = Field(
        default_factory=ThreatMonConfig,
    )
