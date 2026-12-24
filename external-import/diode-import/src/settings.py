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
        description="A UUID v4 that uniquely identifies this connector instance in OpenCTI. Must be unique across all connectors.",
        default="0f111f08-9337-4424-a978-5d72b1db6ccc",
    )
    name: str = Field(
        description="Name of the connector, as displayed in the OpenCTI connectors list.",
        default="Diode Import",
    )
    scope: ListFromString = Field(
        description="Comma-separated list of scopes under which the connector is registered in OpenCTI.",
        default=["diode-import"],
    )
    duration_period: SkipJsonSchema[None] = Field(
        description="Not used: the connector keeps its own scheduling.",
        default=None,
    )
    run_and_terminate: bool = Field(
        description="If `true`, the connector runs a single import pass and then exits. If `false`, it keeps polling the configured sources.",
        default=False,
    )


class DiodeImportConfig(BaseConfigModel):
    """Settings specific to the Diode Import connector."""

    get_from_directory: bool = Field(
        description="Enable consumption of bundle files from a local directory. This is enabled by default, but without `get_from_directory_path` nothing is imported from the directory and a warning is logged.",
        default=True,
    )
    get_from_directory_path: str | None = Field(
        description="Absolute path of the directory containing the exported bundle files (JSON). Only used when `get_from_directory` is `true`. If it is not set, nothing is imported from the directory and a warning is logged.",
        default=None,
    )
    get_from_directory_retention: int = Field(
        ge=0,
        description="Number of days to keep files in the directory before they are deleted by the cleanup. `0` disables the retention cleanup.",
        default=7,
    )
    get_from_s3: bool = Field(
        description="Enable consumption of bundle objects from an S3 bucket. The bucket and credentials default to the OpenCTI S3 configuration unless overridden.",
        default=False,
    )
    get_from_s3_bucket: str | None = Field(
        description="Name of the S3 bucket to read bundles from. If not set, the bucket of the OpenCTI S3 configuration is used.",
        default=None,
    )
    get_from_s3_folder: str = Field(
        description="Folder (key prefix) of the bucket containing the bundles. Use `/` or `.` to read from the bucket root.",
        default="connectors",
    )
    get_from_s3_retention: int = Field(
        ge=0,
        description="Number of days to keep objects in the S3 folder before they are deleted by the cleanup. `0` disables the retention cleanup.",
        default=7,
    )
    s3_endpoint: str | None = Field(
        description="Hostname of the S3 endpoint, without scheme or port. If not set, the endpoint of the OpenCTI S3 configuration is used.",
        default=None,
    )
    s3_port: int | None = Field(
        ge=1,
        le=65535,
        description="TCP port of the S3 endpoint (1-65535). If not set, the port of the OpenCTI S3 configuration is used.",
        default=None,
    )
    s3_access_key: SecretStr | None = Field(
        description="Access key used to authenticate against S3. If not set, the access key of the OpenCTI S3 configuration is used.",
        default=None,
    )
    s3_secret_key: SecretStr | None = Field(
        description="Secret key used to authenticate against S3. If not set, the secret key of the OpenCTI S3 configuration is used.",
        default=None,
    )
    s3_use_ssl: bool | None = Field(
        description="Use HTTPS for the S3 connection if `true`, HTTP if `false`. If not set, the SSL setting of the OpenCTI S3 configuration is used.",
        default=None,
    )
    s3_bucket_region: str | None = Field(
        description="AWS region of the S3 bucket (for example `us-east-1`). If not set, the region of the OpenCTI S3 configuration is used.",
        default=None,
    )
    delete_after_import: bool = Field(
        description="Delete each file or S3 object right after it has been imported successfully. If `false`, processed items are kept until the retention cleanup removes them.",
        default=True,
    )
    applicant_mappings: ListFromString = Field(
        description=(
            "Comma-separated `source_id:target_id` pairs mapping the applicant ID "
            "found in the bundles to the OpenCTI user ID used as applicant for the "
            "import. Malformed entries are ignored with a warning."
        ),
        default=[],
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Diode Import connector."""

    connector: DiodeImportConnectorConfig = Field(
        default_factory=DiodeImportConnectorConfig
    )
    diode_import: DiodeImportConfig = Field(default_factory=DiodeImportConfig)
