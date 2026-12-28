"""OpenCTI Export File YARA connector settings module."""

from connectors_sdk import (
    BaseInternalExportFileConnectorConfig,
    BaseInternalExportFileConnectorSettings,
    ListFromString,
)
from pydantic import Field


class ExportFileYARAConnectorConfig(BaseInternalExportFileConnectorConfig):
    """Defaults of the `connector` section for the Export File YARA connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="9bd82386-3539-4573-9f6f-3fd21bb8a914",
    )
    name: str = Field(
        description="The name of the connector.",
        default="ExportFileYARA",
    )
    scope: ListFromString = Field(
        description="The scope of the connector, the MIME type of the exported files.",
        default=["text/yara+plain"],
    )


class ConnectorSettings(BaseInternalExportFileConnectorSettings):
    """Settings of the Export File YARA connector."""

    connector: ExportFileYARAConnectorConfig = Field(
        default_factory=ExportFileYARAConnectorConfig
    )
