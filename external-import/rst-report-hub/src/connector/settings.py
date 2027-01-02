from datetime import timedelta
from typing import Any

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    DeprecatedField,
    ListFromString,
)
from dateutil.parser import parse
from pydantic import Field, SecretStr, field_validator


class ExternalImportConnectorConfig(BaseExternalImportConnectorConfig):
    """
    Override the `BaseExternalImportConnectorConfig` to add parameters and/or defaults
    to the configuration for connectors of type `EXTERNAL_IMPORT`.
    """

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="6811c83a-6a01-4c2d-8d7d-db7d0284a0ee",
    )
    name: str = Field(
        description="The name of the connector.",
        default="RST Report Hub",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["application/json", "application/pdf"],
    )
    duration_period: timedelta = Field(
        description="The period of time to await between two runs of the connector.",
        default=timedelta(minutes=5),
    )


class RstReportHubConfig(BaseConfigModel):
    """
    Define parameters and/or defaults for the configuration specific to the `RstReportHubConnector`.
    """

    base_url: str = Field(
        default="https://api.rstcloud.net/v1",
        description="RST Cloud API base URL. In some cases, you may want to use a local API endpoint.",
    )
    api_key: SecretStr = Field(
        description="Your API Key for accessing RST Cloud.",
    )
    connection_timeout: int = Field(
        default=30,
        gt=0,
        description="Connection timeout to the API in seconds.",
    )
    read_timeout: int = Field(
        default=60,
        gt=0,
        description="Read timeout of one API request in seconds.",
    )
    retry_delay: int = Field(
        default=30,
        ge=0,
        description="How long to wait in seconds before next attempt to connect to the API.",
    )
    retry_attempts: int = Field(
        default=5,
        ge=1,
        description="How many times to try to get the list of reports, including the first try.",
    )
    proxy: str | None = Field(
        default=None,
        description=(
            "Proxy URL for the requests to RST Cloud only. When empty, the standard "
            "`HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables are used."
        ),
        examples=["http://proxy.example.com:8080"],
    )
    import_start_date: str = Field(
        default="",
        description='Date from which you want to retrieve the reports in the format "%Y%m%d" (for example, 20240527). By default, this start date is calculated as 7 days ago.',
    )
    fetch_interval: int | None = DeprecatedField(
        default=None,
        description="Time to wait between two runs of the connector, in seconds.",
        deprecated="Use 'CONNECTOR_DURATION_PERIOD' in the 'connector' section instead.",
        new_namespace="connector",
        new_namespaced_var="duration_period",
        new_value_factory=lambda x: timedelta(seconds=int(x)),
    )
    language: str = Field(
        default="eng",
        description="Language of the RST Report Hub content. Reach out to support@rstcloud.com if you want to update this parameter.",
    )
    create_observables: bool = Field(
        default=False,
        description="Whether observables are to be created in addition to indicators.",
    )
    create_related_to: bool = Field(
        default=True,
        description="Whether `related-to` relationships are to be created or not.",
    )
    create_custom_ttps: bool = Field(
        default=True,
        description="Whether `attack-pattern` objects with custom names (not present in MITRE ATT&CK) are to be created or not.",
    )
    report_labels_disabled: str = Field(
        default="",
        description="Comma-separated list of labels to ignore when creating Report objects. It does not prevent reports from being created.",
    )
    set_detection_flag: bool = Field(
        default=False,
        description="Whether indicators from reports should be set for detection or not.",
    )
    report_files: ListFromString = Field(
        default=["pdf"],
        description=(
            "Versions of the report to attach: `pdf`, `md` (Markdown), or both as "
            "`pdf,md`. A missing file is skipped with a log message."
        ),
    )
    no_file_trigger_import: bool = Field(
        default=True,
        description=(
            "Whether the files attached to imported reports should not trigger "
            "file import connectors. Set to false to trigger them."
        ),
    )

    @field_validator("import_start_date", mode="before")
    @classmethod
    def _check_import_start_date(cls, value: Any) -> str:
        """Accept a date, also as a YAML number, and return it as `%Y%m%d`."""
        value = str(value or "").strip()
        return parse(value).strftime("%Y%m%d") if value else ""


class ConnectorSettings(BaseConnectorSettings):
    """
    Override `BaseConnectorSettings` to include `ExternalImportConnectorConfig` and `RstReportHubConfig`.
    """

    connector: ExternalImportConnectorConfig = Field(
        default_factory=ExternalImportConnectorConfig
    )
    rst_report_hub: RstReportHubConfig = Field(default_factory=RstReportHubConfig)
