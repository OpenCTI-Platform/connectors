"""Connector configuration."""

from datetime import timedelta
from typing import Annotated, Any

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    ListFromString,
)
from pydantic import AfterValidator, Field, HttpUrl, SecretStr, field_validator

INDICATOR_CLASSES = ("c2", "delivery", "payload")


def _check_indicator_classes(values: list[str]) -> list[str]:
    values = [value.lower() for value in values]
    unknown = sorted(set(values) - set(INDICATOR_CLASSES))
    if unknown or not values:
        raise ValueError(
            f"use one or more of {', '.join(INDICATOR_CLASSES)} (got: {', '.join(unknown) or 'nothing'})"
        )
    return values


def _check_countries(values: list[str]) -> list[str]:
    values = [value.upper() for value in values]
    if any(len(value) != 2 or not value.isalpha() for value in values):
        raise ValueError("use ISO 3166 two-letter country codes, for example IN,TR,BR")
    return values


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Options common to every external import connector."""

    id: str = Field(
        description="A unique UUIDv4 identifier for this connector instance.",
        default="ccff6245-4d88-4404-bd63-c15ef967058a",
    )
    name: str = Field(
        description="The name of the connector.",
        default="TajApps Android C2 Feed",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, i.e. the types of entities it imports.",
        default=["Indicator", "Malware", "Stix-Cyber-Observable"],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs, as an ISO 8601 duration. The free feed "
        "changes once an hour. With an API key, `PT15M` or even `PT5M` makes sense.",
        default=timedelta(hours=1),
    )


class TajAppsAndroidC2Config(BaseConfigModel):
    """Options of this connector."""

    api_key: SecretStr | None = Field(
        description="API key of a TajApps Android C2 Feed subscription (`tcf_...`). Leave it "
        "empty to use the free feed, which has the same indicators 7 days later.",
        default=None,
    )
    api_base_url: HttpUrl = Field(
        description="Base URL of the real-time API, used when an API key is set.",
        default=HttpUrl("https://feed.tajapps.com/v1"),
    )
    free_feed_url: HttpUrl = Field(
        description="URL of the free feed, used when no API key is set.",
        default=HttpUrl("https://tajapps.com/research/iocs/feed/all.json"),
    )
    import_since: DatetimeFromIsoString = Field(
        description="First run only: import the indicators published since this date. ISO 8601 "
        "duration (`P90D` = the last 90 days) or date. Later runs import every change.",
        default="P90D",
    )
    indicator_classes: Annotated[
        ListFromString, AfterValidator(_check_indicator_classes)
    ] = Field(
        description="What to import: `c2` (command-and-control servers), `delivery` (sites "
        "and URLs that hand out the malware) and `payload` (SHA-256 of the APK files).",
        default=list(INDICATOR_CLASSES),
    )
    target_countries: Annotated[ListFromString, AfterValidator(_check_countries)] = (
        Field(
            description="Import only the indicators of malware that targets these countries "
            "(ISO 3166 two-letter codes, for example `IN,TR,BR`). Empty: no filter.",
            default=[],
        )
    )
    create_observables: bool = Field(
        description="Also create the observables, and the links between an APK, the site "
        "that delivers it and its C2 server.",
        default=True,
    )

    @field_validator("api_key", mode="before")
    @classmethod
    def _check_api_key(cls, value: Any) -> Any:
        """An empty value means the free feed. A placeholder must not mean that silently."""
        if value is None or isinstance(value, SecretStr):
            return value
        value = str(value).strip()
        if not value:
            return None
        if not value.startswith("tcf_"):
            raise ValueError(
                "a feed API key starts with 'tcf_'. Leave the setting empty to use the free feed"
            )
        return value


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """All the settings of the connector."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    tajapps_android_c2: TajAppsAndroidC2Config = Field(
        default_factory=TajAppsAndroidC2Config
    )
