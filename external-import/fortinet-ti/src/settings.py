"""OpenCTI Fortinet TI connector settings module."""

from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from pydantic import ConfigDict, Field, SecretStr


class FortinetConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Fortinet TI connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="217c5fae-8839-4531-9903-59c68866ad6c",
    )
    name: str = Field(
        description="The name of the connector.",
        default="FORTINET-TI",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Fortinet"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(hours=24),
    )


class FortinetConfig(BaseConfigModel):
    """Settings specific to the Fortinet TI connector."""

    api_key: SecretStr = Field(
        description="The Fortinet FortiGuard API key (premium subscription required).",
    )
    url: str = Field(
        description="The Fortinet FortiGuard threat feed URL.",
        default="https://premiumapi.fortinet.com/v1/cti/feed/stix2?cc=all",
    )
    ioc_score: int = Field(
        description=(
            "The score (0 to 100) set on the imported Indicators and Observables "
            "(`x_opencti_score`)."
        ),
        default=50,
        ge=0,
        le=100,
    )
    marking: str = Field(
        description=(
            "The TLP marking applied to imported data: "
            "`TLP:CLEAR`, `TLP:WHITE`, `TLP:GREEN`, `TLP:AMBER`, "
            "`TLP:AMBER+STRICT` or `TLP:RED`."
        ),
        default="TLP:AMBER+STRICT",
    )
    marking_definition: str | None = DeprecatedField(
        default=None,
        deprecated="Use 'FORTINET_MARKING' (`fortinet.marking`) instead.",
        new_namespaced_var="marking",
    )
    interval: int | None = DeprecatedField(
        default=None,
        deprecated="Use 'CONNECTOR_DURATION_PERIOD' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="duration_period",
        new_value_factory=lambda hours: timedelta(hours=int(hours)),
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Fortinet TI connector."""

    # Keep raw values (secrets included) out of the validation error messages.
    model_config = ConfigDict(hide_input_in_errors=True)

    connector: FortinetConnectorConfig = Field(default_factory=FortinetConnectorConfig)
    fortinet: FortinetConfig = Field(default_factory=FortinetConfig)
