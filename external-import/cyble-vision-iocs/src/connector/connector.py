"""The connector: the SDK's external import connector, reporting run errors."""

from connectors_sdk import ExternalImportConnector, report_connector_errors


class CybleVisionIocsConnector(ExternalImportConnector):
    """Report to OpenCTI the errors recorded during each run.

    A failed Cyble call ends the run normally, so the SDK still saves the
    checkpoint of the slices already imported; the error it recorded is then
    reported by ``report_connector_errors`` at the end of the run.
    """

    @report_connector_errors
    def callback(self) -> None:
        super().callback()
