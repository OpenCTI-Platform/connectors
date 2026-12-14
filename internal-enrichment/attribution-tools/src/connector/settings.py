from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from cron_converter import Cron
from pydantic import Field, field_validator


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="074fe435-52e5-45dd-b3eb-f840d9f2fb5d",
    )
    name: str = Field(
        description="The name of the connector.",
        default="attribution-tools",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["Incident"],
    )
    max_tlp: TLPLevel = Field(
        description=(
            "The highest TLP of the incidents the connector is allowed to enrich. "
            "Incidents marked with a higher TLP are skipped."
        ),
        default=TLPLevel.RED,
    )


class AttributionToolsConfig(BaseConfigModel):
    model_training_cron_utc: str = Field(
        description="Schedule of the automatic model retraining, in cron format (UTC).",
        default="0 0 * * *",
    )
    n_training_query_threads: int = Field(
        description=(
            "Number of threads used to fetch data from the platform "
            "in parallel for training."
        ),
        default=4,
        gt=0,
    )
    default_relation_confidence: int = Field(
        description="Confidence (0-100) of the automatically created relationships.",
        default=50,
        ge=0,
        le=100,
    )
    automatic_relation_creation: bool = Field(
        description="Whether to automatically create `attributed-to` relationships.",
        default=False,
    )
    relation_creation_probability_treshold: float = Field(
        description=(
            "Minimum prediction probability (0.0-1.0) required "
            "for the automatic relationship creation."
        ),
        default=0.95,
        ge=0.0,
        le=1.0,
    )
    creator_org_identity_id: str = Field(
        description=(
            "STIX id of the identity set as the creator of the "
            "generated notes and relationships."
        ),
        default="identity--b0963901-cb74-56b2-9add-92c6d1a10332",
    )

    @field_validator("model_training_cron_utc")
    @classmethod
    def _validate_model_training_cron_utc(cls, value: str) -> str:
        """Refuse a malformed cron expression at startup."""
        try:
            Cron(value)
        except ValueError as err:
            raise ValueError(
                f"ATTRIBUTIONTOOLS_MODEL_TRAINING_CRON_UTC is not a valid cron expression: {err}"
            ) from err
        return value

    @field_validator("creator_org_identity_id")
    @classmethod
    def _validate_creator_org_identity_id(cls, value: str) -> str:
        """Refuse an id that is not a STIX identity id."""
        if not value.startswith("identity--"):
            raise ValueError(
                "ATTRIBUTIONTOOLS_CREATOR_ORG_IDENTITY_ID must be a STIX identity id (identity--<uuid>)"
            )
        return value


class ConnectorSettings(BaseInternalEnrichmentConnectorSettings):
    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    attributiontools: AttributionToolsConfig = Field(
        default_factory=AttributionToolsConfig
    )
