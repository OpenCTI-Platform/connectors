"""Connector entry point.

    1. Load and validate the configuration (`ConnectorSettings`), from
       environment variables or `config.yml` -- see `connector/settings.py`.
    2. Create the OpenCTI helper: it registers the connector as an
       `INTERNAL_HUNT` connector, whose scope lists the kinds of value it searches.
    3. Listen to the hunts OpenCTI sends, search Elasticsearch and report.

If the connector fails to start, the full traceback is printed and the process
exits with a non-zero code.
"""

import traceback

from connector import ConnectorSettings, ElasticHuntConnector
from pycti import OpenCTIConnectorHelper

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
        connector = ElasticHuntConnector(settings=settings, helper=helper)
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
