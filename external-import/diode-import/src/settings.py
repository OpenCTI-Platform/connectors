"""OpenCTI Diode Import connector settings module."""

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    ListFromString,
)
from pydantic import Field, SecretStr
from pydantic.json_schema import SkipJsonSchema


class DiodeImportConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Diode Import connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="0f111f08-9337-4424-a978-5d72b1db6ccc",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Diode Import",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["diode-import"],
    )
    duration_period: SkipJsonSchema[None] = Field(
        description="Not used: the connector keeps its own scheduling.",
        default=None,
    )
    run_and_terminate: bool = Field(
        description="Run once and exit if `true`.",
        default=False,
    )


class DiodeImportConfig(BaseConfigModel):
    """Settings specific to the Diode Import connector."""

    get_from_directory: bool = Field(
        description="Enable directory consumption mode.",
        default=True,
    )
    get_from_directory_path: str | None = Field(
        description="Path to the directory containing the exported bundles. Required when directory consumption is enabled.",
        default=None,
    )
    get_from_directory_retention: int = Field(
        description="Days to retain files before deletion (0 = disable).",
        default=7,
    )
    get_from_s3: bool = Field(
        description="Enable S3 consumption mode.",
        default=False,
    )
    get_from_s3_bucket: str | None = Field(
        description="S3 bucket name. If empty, uses the OpenCTI bucket.",
        default=None,
    )
    get_from_s3_folder: str = Field(
        description="Folder/prefix in the bucket. Use '/' or '.' for the root.",
        default="connectors",
    )
    get_from_s3_retention: int = Field(
        description="Days to retain objects before deletion (0 = disable).",
        default=7,
    )
    s3_endpoint: str | None = Field(
        description="S3 endpoint. If empty, uses the OpenCTI S3 configuration.",
        default=None,
    )
    s3_port: int | None = Field(
        description="S3 port. If empty, uses the OpenCTI S3 configuration.",
        default=None,
    )
    s3_access_key: SecretStr | None = Field(
        description="S3 access key. If empty, uses the OpenCTI S3 configuration.",
        default=None,
    )
    s3_secret_key: SecretStr | None = Field(
        description="S3 secret key. If empty, uses the OpenCTI S3 configuration.",
        default=None,
    )
    s3_use_ssl: bool | None = Field(
        description="Use SSL for the S3 connection. If not set, uses the OpenCTI S3 setting.",
        default=None,
    )
    s3_bucket_region: str | None = Field(
        description="S3 bucket region. If empty, uses the OpenCTI S3 configuration.",
        default=None,
    )
    delete_after_import: bool = Field(
        description="Delete files/objects immediately after successful processing.",
        default=True,
    )
    applicant_mappings: ListFromString = Field(
        description=(
            "Mapping of source applicant IDs to target applicant IDs, "
            "as `source_id:target_id` pairs separated by commas."
        ),
        default=[],
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Diode Import connector."""

    connector: DiodeImportConnectorConfig = Field(
        default_factory=DiodeImportConnectorConfig
    )
    diode_import: DiodeImportConfig = Field(default_factory=DiodeImportConfig)
