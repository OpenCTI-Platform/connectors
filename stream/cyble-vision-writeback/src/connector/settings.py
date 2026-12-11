"""Connector configuration.

Values come from environment variables or ``config.yml``. Environment
variables win. The Cyble-specific section is ``cyble_vision_writeback`` /
``CYBLE_VISION_WRITEBACK_*``.
"""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from connectors_sdk.settings.annotated_types import parse_comma_separated_list
from pydantic import Field, HttpUrl, SecretStr, field_validator


def split_ids(value: str) -> list[str]:
    """Split a comma-separated list of IDs, dropping blanks."""
    return [part.strip() for part in value.split(",") if part.strip()]


class StreamConnectorConfig(BaseStreamConnectorConfig):
    """OpenCTI-level options for the write-back connector."""

    id: str = Field(
        description="Unique connector ID. Must differ from the Cyble Vision import connector ID.",
        default="db8442d4-2e03-4bcb-9d9c-7c119d50df61",
    )
    name: str = Field(
        description="Display name in OpenCTI.",
        default="Cyble Vision Writeback",
    )
    scope: ListFromString = Field(
        description="Entity types this connector reacts to.",
        default=["Incident"],
    )
    live_stream_id: str = Field(
        description="ID of the live stream to listen to, created in Data sharing → Live streams. A stream filtered on entity type Incident and label 'cyble' keeps traffic low; 'live' listens to the global stream.",
    )
    live_stream_listen_delete: bool = Field(
        description="Listen to delete events. Disabled by default, since write-back never deletes anything in Vision.",
        default=False,
    )
    live_stream_recover: bool = Field(
        description="Replay stream history on first start. Disabled by default so only new analyst updates are written back.",
        default=False,
    )


class CybleVisionWritebackConfig(BaseConfigModel):
    """Credentials and options for writing back to Cyble Vision."""

    api_base_url: HttpUrl = Field(
        description="Cyble Vision API base URL.",
        default="https://bifrost.cyble.ai",
    )
    api_token: SecretStr = Field(
        description="Cyble Vision API bearer token with permission to update alerts.",
    )
    import_user_ids: str = Field(
        description="ID of the OpenCTI user the Cyble Vision import connector runs as (comma-separated if several). Only Incidents created by this user are written back, and changes made by this user are never echoed back to Vision.",
    )

    # A string rather than a list: the OpenCTI catalog shows a list setting
    # only with a default, and this one must stay required in the deploy form.
    # Input is still parsed like the SDK's ListFromString (comma-separated
    # string, YAML list or JSON array) and stored as a clean comma-separated
    # string.
    @field_validator("import_user_ids", mode="before")
    @classmethod
    def _normalise_import_user_ids(cls, value: object) -> str:
        if not isinstance(value, (str, list)):
            raise ValueError("expected a comma-separated string or a list of IDs")
        ids = [str(i).strip() for i in parse_comma_separated_list(value)]
        ids = [i for i in ids if i]
        if not ids:
            raise ValueError("at least one import user ID is required")
        return ",".join(ids)

    @property
    def import_user_id_set(self) -> set[str]:
        """The import user IDs, split on commas."""
        return set(split_ids(self.import_user_ids))


class ConnectorSettings(BaseStreamConnectorSettings):
    """All configuration sections this connector needs."""

    connector: StreamConnectorConfig = Field(default_factory=StreamConnectorConfig)
    cyble_vision_writeback: CybleVisionWritebackConfig = Field(
        default_factory=CybleVisionWritebackConfig
    )
