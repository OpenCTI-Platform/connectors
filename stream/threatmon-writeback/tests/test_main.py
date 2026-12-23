"""The entry point wiring: settings -> pycti helper -> connector (no OpenCTI)."""

from unittest.mock import MagicMock

import pytest
from conftest import make_settings
from connector import ThreatMonWritebackConnector
from pycti import OpenCTIConnectorHelper


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock the calls OpenCTIConnectorHelper makes to OpenCTI."""
    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


def test_helper_and_connector_are_instantiated(mock_opencti_connector_helper):
    settings = make_settings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    assert helper.connect_live_stream_id == "live"
    assert helper.connect_type == "STREAM"
    connector = ThreatMonWritebackConnector(config=settings, helper=helper)
    assert connector.config == settings
    assert connector.helper == helper
