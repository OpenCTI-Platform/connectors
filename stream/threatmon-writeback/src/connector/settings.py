"""ThreatMon Writeback connector configuration.

Every option is read from environment variables (``OPENCTI_*``,
``CONNECTOR_*``, ``THREATMON_WRITEBACK_*``) or from ``config.yml`` and
validated at startup, so an invalid value stops the connector with a clear
message instead of failing on the first analyst change.
"""

from connector.mapping import THREATMON_STATUSES, normalize_workflow_name
from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from connectors_sdk.settings.annotated_types import parse_comma_separated_list
from pydantic import Field, HttpUrl, SecretStr, field_validator

DEFAULT_STATUS_MAPPING = (
    "NEW:Open,OPEN:Open,IN_PROGRESS:In Progress,CLOSED:Resolved,"
    "RESOLVED:Resolved,DONE:Resolved,DECLINED:Ignore,REJECTED:Ignore,"
    "CANCELED:Ignore,CANCELLED:Ignore,IGNORED:Ignore,FALSE_POSITIVE:False Positive"
)


class StreamConnectorConfig(BaseStreamConnectorConfig):
    """Connector-level options, with ThreatMon Writeback defaults."""

    id: str = Field(
        description="The unique identifier of the connector (a UUIDv4). "
        "Must differ from the ThreatMon import connector ID.",
        default="1bc79362-0a82-496b-a304-108a766e5673",
    )
    name: str = Field(
        description="The name of the connector.",
        default="ThreatMon Writeback",
    )
    scope: ListFromString = Field(
        description="The entity types this connector reacts to.",
        default=["Incident", "Case-Incident"],
    )
    live_stream_id: str = Field(
        description="The ID of the live stream to listen to (Data sharing > Live "
        "streams). A stream filtered on Incident and Case-Incident created by "
        "ThreatMon keeps the traffic low; `live` listens to the global stream.",
    )
    live_stream_listen_delete: bool = Field(
        description="Listen to delete events. Off: deleting an Incident in OpenCTI "
        "never changes the ThreatMon alarm.",
        default=False,
    )
    live_stream_recover: bool = Field(
        description="Replay the stream history on the first start. Off, so that "
        "only new analyst changes are written back.",
        default=False,
    )


class ThreatMonWritebackConfig(BaseConfigModel):
    """Options specific to the ThreatMon Writeback connector."""

    api_url: HttpUrl = Field(
        description="The ThreatMon External API base URL (without `/v1`).",
        default=HttpUrl("https://external.threatmonit.io/api/threatmon/external"),
    )
    api_key: SecretStr = Field(
        description="The ThreatMon External API Key (ThreatMon dashboard, Settings > "
        "Integrations > Settings).",
    )
    customer_name: str = Field(
        description="MSSP accounts only: the sub company the alarms belong to "
        "(exactly as in the ThreatMon dashboard, case-sensitive). Use the same "
        "value as the import connector.",
        default="",
    )
    # A string rather than a list: the OpenCTI catalog shows a list setting
    # only with a default, and this one must stay required in the deploy form.
    import_user_ids: str = Field(
        description="The ID of the OpenCTI user the ThreatMon import connector runs "
        "as (comma-separated if several). Only Incidents and Cases created by this "
        "user are written back, and changes made by this user are never sent to "
        "ThreatMon.",
    )
    status_mapping: str = Field(
        description="OpenCTI workflow status names and the ThreatMon status each one "
        "sets, as `NAME:Status` pairs separated by commas. Names are matched without "
        "case, and spaces or dashes count as underscores. ThreatMon accepts Open, In "
        "Progress, Ignore, Resolved and False Positive. A workflow status that is not "
        "listed is not written back.",
        default=DEFAULT_STATUS_MAPPING,
    )

    @field_validator("import_user_ids", mode="before")
    @classmethod
    def _normalise_import_user_ids(cls, value: object) -> str:
        if not isinstance(value, (str, list)):
            raise ValueError("expected a comma-separated string or a list of IDs")
        ids = [str(i).strip() for i in parse_comma_separated_list(value)]
        ids = [i for i in ids if i and i != "ChangeMe"]
        if not ids:
            raise ValueError("at least one import user ID is required")
        return ",".join(ids)

    @field_validator("api_key")
    @classmethod
    def _check_api_key(cls, value: SecretStr) -> SecretStr:
        key = value.get_secret_value().strip()
        if not key or key == "ChangeMe":
            raise ValueError("set the ThreatMon External API Key")
        return SecretStr(key)

    @field_validator("customer_name")
    @classmethod
    def _strip_customer_name(cls, value: str) -> str:
        return value.strip()

    @field_validator("status_mapping")
    @classmethod
    def _check_status_mapping(cls, value: str) -> str:
        parse_status_mapping(value)
        return value

    @property
    def import_user_id_set(self) -> set[str]:
        """The import user IDs."""
        return {part for part in self.import_user_ids.split(",") if part}

    @property
    def status_map(self) -> dict[str, str]:
        """Normalized OpenCTI workflow name -> ThreatMon status."""
        return parse_status_mapping(self.status_mapping)


def parse_status_mapping(value: str) -> dict[str, str]:
    """Parse `NAME:Status,...` into a dict keyed by the normalized name."""
    allowed = {status.lower(): status for status in THREATMON_STATUSES}
    mapping: dict[str, str] = {}
    for pair in value.split(","):
        if not pair.strip():
            continue
        name, sep, status = pair.partition(":")
        key = normalize_workflow_name(name)
        if not sep or not key:
            raise ValueError(f"expected NAME:Status, got {pair.strip()!r}")
        threatmon = allowed.get(status.strip().lower())
        if threatmon is None:
            raise ValueError(
                f"{status.strip()!r} is not a ThreatMon status; use one of "
                + ", ".join(THREATMON_STATUSES)
            )
        mapping[key] = threatmon
    if not mapping:
        raise ValueError("the status mapping is empty")
    return mapping


class ConnectorSettings(BaseStreamConnectorSettings):
    """All configuration sections this connector needs."""

    connector: StreamConnectorConfig = Field(default_factory=StreamConnectorConfig)
    threatmon_writeback: ThreatMonWritebackConfig = Field(
        default_factory=ThreatMonWritebackConfig
    )
