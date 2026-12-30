import os
import sys
from unittest.mock import MagicMock

import pytest
from pydantic import SecretStr

# Let test files import "src.connector" the same way `__main__.py` does.
sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from src.connector import ConnectorAbuseIPDB  # noqa: E402


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.api.label.read_or_create_unchecked.return_value = {"value": "whitelist"}
    helper.stix2_create_bundle.side_effect = lambda objects: list(objects)
    return helper


@pytest.fixture
def connector(helper):
    config = MagicMock()
    config.abuseipdb.api_key = SecretStr("test-api-key")
    config.abuseipdb.max_tlp = "TLP:AMBER"
    return ConnectorAbuseIPDB(config, helper)
