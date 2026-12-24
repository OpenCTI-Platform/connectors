import os
import sys
from unittest.mock import MagicMock

import pytest
from browser_fixtures import (  # noqa: F401  # pylint: disable=unused-import
    autoconsent,
    chromium,
)
from connector_fixtures import connector  # noqa: F401  # pylint: disable=unused-import
from network_fixtures import (  # noqa: F401  # pylint: disable=unused-import
    fake_internet,
    local_server,
    no_proxy_environment,
    proxy_tls,
    socks_proxy,
    tls_upstream_proxy,
    upstream_proxy,
)

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock all heavy dependencies of OpenCTIConnectorHelper, typically API calls to OpenCTI."""

    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())
