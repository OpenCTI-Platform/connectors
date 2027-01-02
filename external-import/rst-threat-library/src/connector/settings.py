from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    DatetimeFromIsoString,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, HttpUrl, SecretStr, field_validator

OBJECT_TYPES = ("intrusion-sets", "malware", "tools", "campaigns")


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Connector-level configuration."""

    id: str = Field(
        description="The unique identifier of the connector.",
        default="31aaed3a-de62-4f4f-ab3b-888e0fc292a4",
    )
    name: str = Field(
        description="The name of the connector.",
        default="RST Threat Library",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, e.g. the type of entities it imports.",
        default=["intrusion-set", "malware", "tool", "campaign"],
    )
    duration_period: timedelta = Field(
        description="Time to wait between two runs of the connector, "
        "as an ISO 8601 duration (e.g. `PT1H` for one hour).",
        default=timedelta(hours=1),
    )
    tlp_level: TLPLevel = Field(
        description="TLP marking applied to every object imported by this connector.",
        default=TLPLevel.CLEAR,
    )


class RstThreatLibraryConfig(BaseConfigModel):
    """Configuration specific to the RST Threat Library connector."""

    baseurl: HttpUrl = Field(
        description="RST Cloud API base URL.",
        default=HttpUrl("https://api.rstcloud.net/v1"),
    )
    apikey: SecretStr = Field(
        description="RST Cloud Threat Library API key.",
    )
    auth_header: str = Field(
        description="Name of the HTTP header used to send the API key.",
        default="x-api-key",
    )
    object_types: ListFromString = Field(
        description="Threat object types to import. Allowed values: "
        "intrusion-sets, malware, tools, campaigns.",
        default=list(OBJECT_TYPES),
    )
    import_since: DatetimeFromIsoString | None = Field(
        description="The start date (ISO 8601 format) for importing data. "
        "Can be either absolute e.g., a given date like '2023-01-01T00:00:00Z' or "
        "relative e.g., a given period of time like 'P30D' (meaning '30 days ago'). "
        "Used on the first run of each object type only; later runs resume from "
        "the connector state. By default the whole catalogue is imported, because "
        "names can only be compared when all of them are known.",
        default=None,
    )
    page_size: int = Field(
        description="Number of objects asked per API request. "
        "It is also the maximum size of a bundle. Malware objects have many "
        "references, so large pages can be refused by the API.",
        default=20,
        gt=0,
        le=1000,
    )
    timeout: int = Field(
        description="Timeout of one API request, in seconds.",
        default=120,
        gt=0,
    )
    retry: int = Field(
        description="Number of retries of an API request on a temporary error "
        "(HTTP 408, 429 and 5xx).",
        default=3,
        ge=0,
    )
    ssl_verify: bool = Field(
        description="Verify the TLS certificate of the API.",
        default=True,
    )
    proxy: str | None = Field(
        description="Optional HTTP proxy URL used for the API requests.",
        default=None,
    )

    sync_labels: ListFromString = Field(
        description="Labels added to every imported object.",
        default=["RST Threat Library"],
    )
    merge_split: bool = Field(
        description="Merge duplicates and split wrongly grouped threats when RST Cloud "
        "changes its naming. A merge cannot be undone in OpenCTI and can change "
        "entities created by other sources. The protections are the max confidence "
        "of the connector user and the two `reconcile_*` settings.",
        default=False,
    )
    reconcile_exclude_labels: ListFromString = Field(
        description="Entities with one of these labels are never merged or split.",
        default=[],
    )
    reconcile_allow_created_by: ListFromString = Field(
        description="If set, only entities created by one of these authors are merged "
        "or split. Values are identity STIX ids (`identity--...`).",
        default=[],
    )

    @field_validator("import_since", mode="before")
    @classmethod
    def _empty_is_none(cls, value: object) -> object:
        """Read an empty environment variable as no date."""
        return None if value == "" else value

    @field_validator("object_types")
    @classmethod
    def _check_object_types(cls, value: list[str]) -> list[str]:
        """Accept only the object types known by the connector."""
        unknown = [item for item in value if item not in OBJECT_TYPES]
        if unknown:
            raise ValueError(
                f"Unknown object types {unknown}. Allowed: {list(OBJECT_TYPES)}."
            )
        return value


class ConnectorSettings(BaseExternalImportConnectorSettings):
    """Connector configuration loaded from environment variables and config.yml."""

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    rst_threat_library: RstThreatLibraryConfig = Field(
        default_factory=RstThreatLibraryConfig
    )
