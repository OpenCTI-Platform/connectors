"""Connector class of the template.

`ExternalImportConnector` (`connectors-sdk`) runs the whole loop, but it does
not report the errors of a run to OpenCTI yet: `callback()` is decorated here
with `report_connector_errors`, which records every `ConnectorError` created
during the run (`ProviderApi*Error`, `DataConversionError`...) and raises them
at the end of the run so that pycti sends them to the platform. The linter
check VC328 requires new connectors to report their run errors.

shortcut: remove this class and use `ExternalImportConnector` directly in
`main.py` once the SDK base class reports the errors itself
(OpenCTI-Platform/connectors#8702).
"""

from connectors_sdk import ExternalImportConnector, report_connector_errors


class TemplateConnector(ExternalImportConnector):
    """External-import connector reporting the errors of each run to OpenCTI."""

    @report_connector_errors
    def callback(self) -> None:
        """Run the connector once, reporting the errors created during the run."""
        super().callback()
