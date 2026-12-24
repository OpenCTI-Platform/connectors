"""OpenCTI HarfangLab Intel connector settings module."""

from typing import Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
    ListFromString,
)
from pydantic import Field, SecretStr


class HarfanglabIntelConnectorConfig(BaseStreamConnectorConfig):
    """Defaults of the `connector` section for the HarfangLab Intel connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="b34811b3-8c57-4bfd-84fd-f87740340fb7",
    )
    name: str = Field(
        description="The name of the connector, as displayed in OpenCTI.",
        default="HarfangLab Intel",
    )
    scope: ListFromString = Field(
        description=(
            "The scope of the connector, as a comma-separated list of labels "
            "(for example `harfanglab`)."
        ),
        default=["harfanglab"],
    )
    live_stream_recover: bool = Field(
        description=(
            "Where the connector starts reading the live stream on its first run "
            "(no existing state). When `true`, it sends the current matching data "
            "from the OpenCTI database (up to `live_stream_recover_iso_date` if "
            "set) as an initial snapshot, then live events. When `false`, there "
            "is no database snapshot: without `live_stream_start_timestamp` it "
            "reads from the oldest event still kept in the platform stream "
            "(limited by the platform's `redis:trimming` setting, about one "
            "month by default), so older data that did not change since is "
            "never sent. Set `live_stream_start_timestamp` (epoch in "
            "milliseconds) to start from a point in time."
        ),
        default=True,
    )


class HarfanglabIntelConfig(BaseConfigModel):
    """Settings specific to the HarfangLab Intel connector."""

    url: str = Field(
        description=(
            "The base URL of the HarfangLab instance the rules are pushed to "
            "(for example `https://harfanglab.example.com`)."
        ),
    )
    ssl_verify: bool = Field(
        description=(
            "Whether to verify the SSL certificate of the HarfangLab instance. "
            "Set to `false` only for instances with a self-signed certificate."
        ),
        default=True,
    )
    token: SecretStr = Field(
        description=(
            "The HarfangLab API token used to authenticate against the instance. "
            "It must be allowed to read and write threat intelligence sources "
            "and rules."
        ),
    )
    source_list_name: str = Field(
        description=(
            "The name of the HarfangLab source list the rules are stored in. "
            "The list is looked up by exact name and created when it does not "
            "exist (for example `from_OpenCTI`)."
        ),
    )
    remove_indicator: bool = Field(
        description=(
            "How to handle an indicator deleted in OpenCTI. When `true`, its "
            "rule is permanently deleted from HarfangLab. When `false`, the "
            "rule is only disabled and stays in HarfangLab."
        ),
        default=False,
    )
    rule_maturity: Literal["stable", "testing"] = Field(
        description=(
            "The status given to the rules created in HarfangLab. "
            "Accepted values are `stable` and `testing`."
        ),
    )


class ConnectorSettings(BaseStreamConnectorSettings):
    """Settings of the HarfangLab Intel connector."""

    connector: HarfanglabIntelConnectorConfig = Field(
        default_factory=HarfanglabIntelConnectorConfig
    )
    harfanglab_intel: HarfanglabIntelConfig = Field(
        default_factory=HarfanglabIntelConfig
    )
