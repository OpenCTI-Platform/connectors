"""Entry point for the 0DIN Threat Feed external import connector."""

import traceback

from connector import ConnectorSettings, ConnectorState
from connector.processors import PublicDisclosuresProcessor, ThreatFeedProcessor
from connectors_sdk import ConfigValidationError, ExternalImportConnector


def main() -> None:
    """Load settings and start the connector."""
    settings = ConnectorSettings()
    state = ConnectorState()

    data_processors = []
    if settings.odin.import_public_disclosures:
        data_processors.append(PublicDisclosuresProcessor())
    if settings.odin.import_threat_feed and settings.odin.api_key:
        data_processors.append(ThreatFeedProcessor())

    if not data_processors:
        raise ConfigValidationError(
            "No 0DIN feed enabled: enable import_public_disclosures or "
            "provide ODIN_API_KEY with import_threat_feed enabled"
        )

    connector = ExternalImportConnector(
        settings=settings,
        state=state,
        data_processors=data_processors,
    )
    connector.start()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        traceback.print_exc()
        exit(1)
