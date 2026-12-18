import runpy
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from src import SekoiaConnector


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock the heavy parts of OpenCTIConnectorHelper, mainly the calls to OpenCTI."""

    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


def test_connector_settings_is_instantiated(connector_settings):
    assert isinstance(connector_settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(
    mock_opencti_connector_helper, connector_settings
):
    helper = OpenCTIConnectorHelper(config=connector_settings.to_helper_config())

    assert helper.opencti_url == str(connector_settings.opencti.url)
    assert helper.opencti_token == connector_settings.opencti.token.get_secret_value()
    assert helper.connect_id == connector_settings.connector.id
    assert helper.connect_name == connector_settings.connector.name
    assert helper.connect_scope == ",".join(connector_settings.connector.scope)
    assert helper.log_level == connector_settings.connector.log_level.upper()


def test_connector_is_instantiated(mock_opencti_connector_helper, connector_settings):
    helper = OpenCTIConnectorHelper(config=connector_settings.to_helper_config())

    connector = SekoiaConnector(connector_settings, helper)

    sekoia = connector_settings.sekoia
    assert connector.config == connector_settings
    assert connector.helper == helper
    assert connector.duration_period == connector_settings.connector.duration_period
    assert connector.api_key == sekoia.api_key.get_secret_value()
    assert connector.base_url == sekoia.base_url
    assert connector.collection == sekoia.collection
    assert connector.start_date == sekoia.start_date
    assert connector.limit == sekoia.limit
    assert connector.create_observables == sekoia.create_observables
    assert connector.import_source_list == sekoia.import_source_list
    assert connector.import_ioc_relationships == sekoia.import_ioc_relationships
    assert connector.confidence_score == sekoia.confidence_score
    assert connector.send_confidence == sekoia.send_confidence
    assert connector.max_external_references == sekoia.max_external_references


def test_main_runs_connector_with_settings(
    monkeypatch, mock_opencti_connector_helper, connector_settings
):
    # Run `python -m src` with the stub settings, and stop before the run loop.
    monkeypatch.setattr("src.ConnectorSettings", type(connector_settings))
    run = MagicMock()
    monkeypatch.setattr(SekoiaConnector, "run", run)
    init = MagicMock(return_value=None)
    monkeypatch.setattr(SekoiaConnector, "__init__", init)

    runpy.run_module("src", run_name="__main__")

    settings, helper = init.call_args.args
    assert isinstance(settings, type(connector_settings))
    assert isinstance(helper, OpenCTIConnectorHelper)
    assert helper.connect_id == connector_settings.connector.id
    run.assert_called_once()
