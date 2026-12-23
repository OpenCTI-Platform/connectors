"""OpenCTI Google Drive connector settings module."""

from datetime import timedelta

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from pydantic import Field, SecretStr


class GoogleDriveConnectorConfig(BaseExternalImportConnectorConfig):
    """Defaults of the `connector` section for the Google Drive connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="e865dd25-fd05-4aa2-a446-62224a383056",
    )
    name: str = Field(
        description="The name of the connector.",
        default="Google Drive",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["google-drive"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(minutes=5),
    )


class GoogleDriveConfig(BaseConfigModel):
    """Settings specific to the Google Drive connector."""

    project_id: str = Field(
        description="Project ID of the Google service account.",
    )
    private_key_id: SecretStr = Field(
        description="Private key ID of the Google service account.",
    )
    private_key: SecretStr = Field(
        description="Private key of the Google service account.",
    )
    client_email: str = Field(
        description="Client email of the Google service account.",
    )
    client_id: str = Field(
        description="Client ID of the Google service account.",
    )
    client_x509_cert_url: str = Field(
        description="Client X509 certificate URL of the Google service account.",
    )
    folder_name: str = Field(
        description="Name of the Google Drive folder to import files from.",
    )
    types: ListFromString = Field(
        description="MIME types of the files to import.",
        default=[
            "application/pdf",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ],
    )
    report_author: str = Field(
        description="Name of the organization set as author of the reports.",
    )
    report_type: str = Field(
        description="Report type of the created reports.",
        default="threat-report",
    )
    report_marking: str = Field(
        description=(
            "TLP marking of the created reports: 'TLP:CLEAR', 'TLP:WHITE', "
            "'TLP:GREEN', 'TLP:AMBER' or 'TLP:RED'."
        ),
        default="TLP:AMBER",
    )
    report_labels: ListFromString = Field(
        description="Labels added to the created reports.",
        default=["google-drive", "import"],
    )
    interval: int | None = DeprecatedField(
        deprecated="Use 'CONNECTOR_DURATION_PERIOD' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="duration_period",
        new_value_factory=lambda minutes: timedelta(minutes=int(minutes)),
    )


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the Google Drive connector."""

    connector: GoogleDriveConnectorConfig = Field(
        default_factory=GoogleDriveConnectorConfig
    )
    google_drive: GoogleDriveConfig = Field(default_factory=GoogleDriveConfig)
