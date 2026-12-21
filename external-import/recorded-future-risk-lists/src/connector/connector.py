"""Connector reporting the errors of each run to OpenCTI."""

from connectors_sdk import ExternalImportConnector, report_connector_errors


class RiskListsConnector(ExternalImportConnector):
    """External import connector reporting the errors of each run to OpenCTI.

    shortcut: the SDK base class does not report them yet, so the callback is
    decorated here. Remove this class once ExternalImportConnector does it
    (OpenCTI-Platform/connectors#8702).
    """

    @report_connector_errors
    def callback(self) -> None:
        """Run the connector once, reporting the errors created during the run."""
        super().callback()
