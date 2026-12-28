# -*- coding: utf-8 -*-
"""CrowdSec internal enrichment connector main file."""

import traceback

from crowdsec import ConnectorSettings, CrowdSecEnrichment
from pycti import OpenCTIConnectorHelper

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
        crowdsec_connector = CrowdSecEnrichment(config=settings, helper=helper)
        crowdsec_connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
