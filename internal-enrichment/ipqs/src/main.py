# -*- coding: utf-8 -*-
"""IPQS connector main file."""

import traceback

from connector import ConnectorSettings
from ipqs import IPQSConnector
from pycti import OpenCTIConnectorHelper

if __name__ == "__main__":
    try:
        settings = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
        connector = IPQSConnector(config=settings, helper=helper)
        connector.start()
    except Exception:
        traceback.print_exc()
        exit(1)
