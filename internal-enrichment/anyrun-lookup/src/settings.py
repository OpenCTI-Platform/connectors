"""OpenCTI ANY.RUN TI Lookup connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, SecretStr, field_validator


class AnyRunLookupConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Defaults of the `connector` section for the ANY.RUN TI Lookup connector."""

    @field_validator("log_level", mode="before")
    @classmethod
    def _normalize_log_level(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="df0a5fa7-b313-48ac-b0f4-eebe79162697",
    )
    name: str = Field(
        description="The name of the connector.",
        default="ANY.RUN task",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Artifact", "Url"],
    )
    # The connector does not check the TLP yet: None means no limit.
    max_tlp: TLPLevel | None = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Not checked yet: the connector enriches entities of any TLP."
        ),
        default=None,
    )


class AnyRunConfig(BaseConfigModel):
    """Settings specific to the ANY.RUN TI Lookup connector."""

    api_key: SecretStr = Field(
        description="ANY.RUN TI Lookup API-KEY. See the 'Generate API-KEY' section in the README file.",
    )
    lookup_depth: int = Field(
        description="Number of days from the current date for which to look up.",
        default=90,
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the ANY.RUN TI Lookup connector."""

    connector: AnyRunLookupConnectorConfig = Field(
        default_factory=AnyRunLookupConnectorConfig
    )
    anyrun: AnyRunConfig = Field(default_factory=AnyRunConfig)
