"""ThreatMon connector entry point.

The IOC feed runs when THREATMON_IOC_API_KEY is set, the alarm import when
THREATMON_EXTERNAL_API_KEY is set.
"""

import traceback

from connector import ConnectorSettings, ConnectorState, ThreatMonConnector
from connector.data_processors import AlarmsProcessor, IndicatorsProcessor

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        state = ConnectorState()
        data_processors = []
        if settings.threatmon.import_indicators:
            data_processors.append(IndicatorsProcessor())
        if settings.threatmon.import_alarms:
            data_processors.append(AlarmsProcessor())
        connector = ThreatMonConnector(
            settings=settings,
            state=state,
            data_processors=data_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
