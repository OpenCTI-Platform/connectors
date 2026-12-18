"""Connector reporting the errors of each run to OpenCTI."""

from typing import Any

from connectors_sdk import ErrorStore, ExternalImportConnector


class RiskListsConnector(ExternalImportConnector):
    """External import connector returning its run errors to pycti.

    pycti sends the errors a scheduled callback returns to OpenCTI with the
    connector's ping. The processors record them in the `ErrorStore`.
    """

    def callback(self) -> list[dict[str, Any]]:  # type: ignore[override]
        """Run the connector once and return the errors of the run.

        Returns:
            The recorded errors, in the format pycti expects.
        """
        store = ErrorStore()
        # A run starts with an empty store, so only its own errors are reported
        store.clear()
        super().callback()
        errors = [error.convert_to_pycti_format() for error in store.get_errors()]
        store.clear()
        return errors
