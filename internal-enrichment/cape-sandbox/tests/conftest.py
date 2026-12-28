import importlib
import os
import sys

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture(scope="session")
def cape_module():
    """The module holding the connector and its CAPEv2 report parsers."""
    return importlib.import_module("connector.connector")
