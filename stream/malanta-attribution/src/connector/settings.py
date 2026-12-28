"""Configuration model for the Malanta Attribution connector."""

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field


class StreamConnectorConfig(BaseStreamConnectorConfig):
    """Connector-level settings, with defaults suited to this connector."""

    name: str = Field(
        description="The name of the connector.",
        default="Malanta Attribution",
    )
    scope: ListFromString = Field(
        description="Entity types processed by the connector.",
        default=["indicator"],
    )
    live_stream_listen_delete: bool = Field(
        default=False,
        description=(
            "Whether to listen for delete events on the live stream. Disabled by"
            " default: this connector only adds attribution and does not revoke it."
        ),
    )


class MalantaAttributionConfig(BaseConfigModel):
    """Settings specific to deriving attribution from Malanta labels."""

    label_prefix: str = Field(
        description=(
            "Label namespace treated as threat-actor attribution. Labels not"
            " starting with this prefix are ignored."
        ),
        default="apt:",
        examples=["apt:"],
    )
    actor_separators: str = Field(
        description=(
            "Characters splitting several actors inside a single label. Each"
            " character is treated as a separator, so ',;' splits on both. Malanta"
            " occasionally emits comma-joined tokens such as 'apt:APT17,APT5'."
            " Deliberately a plain string rather than a list: a comma-separated"
            " list type cannot represent a comma as a value."
        ),
        default=",",
        examples=[",", ",;"],
    )
    author_name: str = Field(
        description=(
            "Organization credited with the derived Intrusion Sets and"
            " relationships. Keep this identical to the feed's author so derived"
            " attribution merges with the ingested data."
        ),
        default="Malanta.ai",
        examples=["Malanta.ai"],
    )
    source_author: str = Field(
        description=(
            "Only process indicators authored by this organization. Prevents"
            " attributing another feed's `apt:` labels to Malanta when several"
            " sources are ingested into the same platform. Set to an empty string"
            " to process indicators from every source."
        ),
        default="Malanta.ai",
        examples=["Malanta.ai"],
    )
    author_description: str | None = Field(
        description="Optional description for the author organization.",
        default=None,
    )
    create_intrusion_sets: bool = Field(
        description=(
            "Create the Intrusion Set when it does not exist. Disable to emit"
            " only relationships towards Intrusion Sets managed elsewhere."
        ),
        default=True,
    )
    min_confidence: int = Field(
        description=(
            "Skip indicators whose confidence is below this threshold. 0"
            " processes everything."
        ),
        default=0,
        ge=0,
        le=100,
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Full settings: OpenCTI connection, connector behaviour, and mapping."""

    connector: StreamConnectorConfig = Field(default_factory=StreamConnectorConfig)
    malanta_attribution: MalantaAttributionConfig = Field(
        default_factory=MalantaAttributionConfig
    )
