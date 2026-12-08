from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field
from pydantic.json_schema import SkipJsonSchema


class InternalEnrichmentConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Connector section with defaults specific to Import External Reference."""

    name: str = Field(
        description="The name of the connector.",
        default="ImportExternalReference",
    )
    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="5cb8badc-28c0-404a-8ecd-cfba227050b5",
    )
    scope: ListFromString = Field(
        description="The scope (MIME types) handled by the connector.",
        default=["External-Reference"],
    )
    # Hidden from the config schema: external references carry no TLP marking to compare
    # with, so a max TLP would protect nothing. The field stays inherited from the SDK
    # base config.
    max_tlp: SkipJsonSchema[TLPLevel] = Field(default=TLPLevel.RED)


class ImportExternalReferenceConfig(BaseConfigModel):
    """Config fields specific to the Import External Reference connector.

    Mirror of the connector's existing configuration variables.
    """

    import_as_pdf: bool = Field(
        description="Import external references as PDF files.",
        default=True,
    )
    import_as_md: bool = Field(
        description="Import external references as Markdown files.",
        default=True,
    )
    import_pdf_as_md: bool = Field(
        description="If import_as_md is true, try to convert the PDF to Markdown.",
        default=True,
    )
    timestamp_files: bool = Field(
        description="If true, timestamp imported files to prevent overwriting versions.",
        default=False,
    )
    cache_size: int = Field(
        description="Size of the LRU URL cache to prevent fetching the same object repeatedly.",
        default=32,
        gt=0,
    )
    cache_ttl: int = Field(
        description="Time-to-live (in seconds) for cache entries.",
        default=3600,
        gt=0,
    )
    browser_worker_count: int | None = DeprecatedField(
        default=None,
        deprecated=(
            "This setting has no effect any more: the connector handles one external "
            "reference at a time. Run several connector instances to import in parallel."
        ),
        description="Deprecated, no effect: the connector handles one external reference at a time.",
    )
    max_download_size: int = Field(
        description="Maximum download size in bytes. (default: 50MB)",
        default=52428800,  # 50 * 1024 * 1024
        gt=0,
    )


class ConnectorSettings(BaseConnectorSettings):
    connector: InternalEnrichmentConnectorConfig = Field(
        default_factory=InternalEnrichmentConnectorConfig
    )
    import_external_reference: ImportExternalReferenceConfig = Field(
        default_factory=ImportExternalReferenceConfig
    )
