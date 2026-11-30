"""Recorded Future Risk Lists connector entry point."""

import traceback

from connector import ConnectorSettings, ConnectorState, RiskListProcessor
from connectors_sdk import ExternalImportConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        connector = ExternalImportConnector(
            settings=settings,
            state=ConnectorState(),
            # One processor, so one OpenCTI work, per risk list
            data_processors=[
                RiskListProcessor(risk_list)
                for risk_list in settings.recorded_future_risk_lists.risk_lists
            ],
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
