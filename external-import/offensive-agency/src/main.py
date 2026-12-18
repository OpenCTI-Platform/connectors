"""Entry point of the offensive.agency connector."""

import traceback

from connector import ConnectorSettings, ConnectorState
from connector.data_processors import DomainsProcessor, HostsProcessor
from connectors_sdk import BaseDataProcessor, ExternalImportConnector

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        state = ConnectorState()

        data_processors: list[BaseDataProcessor[ConnectorSettings, ConnectorState]] = [
            HostsProcessor()
        ]
        if settings.offensive_agency.import_domains:
            data_processors.append(DomainsProcessor())

        connector = ExternalImportConnector(
            settings=settings,
            state=state,
            data_processors=data_processors,
        )
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
