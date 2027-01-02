"""The ThreatMon connector.

It runs the SDK `ExternalImportConnector` loop with two changes:

- Each data processor runs on its own. In the SDK loop, an error in one
  processor skips the next processors and the state of the whole run is not
  saved. Here the state is saved after every processor and the next
  processors still run. The cursors in the state only move after the data
  was sent, so saving the state after an error never skips data.
- The errors of the run are reported to OpenCTI (`report_connector_errors`):
  they are raised at the end of the run, so they show on the connector page
  even when no work was created (for example, a rejected API key).
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone

from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import ExternalImportConnector, report_connector_errors


class ThreatMonConnector(ExternalImportConnector[ConnectorSettings, ConnectorState]):
    """Import ThreatMon intelligence into OpenCTI."""

    @report_connector_errors
    def callback(self) -> None:
        """Run every data processor, saving the state after each one.

        Raises:
            Exception: The error of the failed data processor, or an
                `ExceptionGroup` when several failed, after all of them ran.
        """
        self.logger.info("Connector's run starting")
        try:
            self.state.load(force=True)
            errors: list[Exception] = []
            for processor in self.data_processors:
                name = type(processor).__name__
                try:
                    processor.process()
                except Exception as err:
                    errors.append(err)
                    self.logger.error(
                        "Data processor failed, its progress is kept",
                        meta={"data_processor": name, "error": str(err)},
                    )
                self.state.save()
            if not errors:
                self.state.last_run = datetime.now(tz=timezone.utc)
                self.state.save()
            self.logger.info(
                "Connector's run completed",
                meta={"failed_data_processors": len(errors)},
            )
        except (KeyboardInterrupt, SystemExit):
            self.logger.info("Connector stopped by user or system")
            sys.exit(0)
        if len(errors) == 1:
            raise errors[0]
        if errors:
            raise ExceptionGroup("ThreatMon data processors failed", errors)
