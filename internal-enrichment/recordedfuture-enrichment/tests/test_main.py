from typing import Any
from unittest.mock import MagicMock

import pytest
from connectors_sdk import DataNotFoundError, ProviderApiServerError
from pycti import OpenCTIConnectorHelper
from rflib import ConnectorSettings, RFEnrichmentConnector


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


class StubConnectorSettings(ConnectorSettings):
    """
    Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
    It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
    """

    @classmethod
    def _load_config_dict(cls, _, handler) -> dict[str, Any]:
        return handler(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "ipv4-addr, ipv6-addr, domain-name, url, stixfile, vulnerability",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:CLEAR",
                },
                "recorded_future": {
                    "token": "SecretStr",
                    "create_indicator_threshold": 42,
                    "vulnerability_enrichment_optional_fields": [
                        "aiInsights",
                        "cpe",
                        "risk",
                    ],
                },
            }
        )


def test_connector_settings_is_instantiated():
    """
    Test that the implementation of `BaseConnectorSettings` (from `connectors-sdk`) can be instantiated successfully:
        - the implemented class MUST have a method `to_helper_config` (inherited from `BaseConnectorSettings`)
        - the method `to_helper_config` MUST return a dict (as in base class)
    """
    settings = StubConnectorSettings()

    assert isinstance(settings, ConnectorSettings)
    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(mock_opencti_connector_helper):
    """
    Test that `OpenCTIConnectorHelper` (from `pycti`) can be instantiated successfully:
        - the value of `settings.to_helper_config` MUST be the expected dict for `OpenCTIConnectorHelper`
        - the helper MUST be able to get its instance's attributes from the config dict

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    """
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.opencti_url == "http://localhost:8080/"
    assert helper.opencti_token == "test-token"
    assert helper.connect_id == "connector-id"
    assert helper.connect_name == "Test Connector"
    assert (
        helper.connect_scope
        == "ipv4-addr,ipv6-addr,domain-name,url,stixfile,vulnerability"
    )
    assert helper.log_level == "ERROR"
    assert helper.connect_auto == True


def test_connector_is_instantiated(mock_opencti_connector_helper):
    """
    Test that the connector's main class can be instantiated successfully:
        - the connector's main class MUST be able to access env/config vars through `self.config`
        - the connector's main class MUST be able to access `pycti` API through `self.helper`

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    """
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    connector = RFEnrichmentConnector(config=settings, helper=helper)

    assert connector.config == settings
    assert connector.helper == helper


@pytest.mark.parametrize(
    "object_marking",
    [
        [{"definition_type": "TLP", "definition": "TLP:GREEN"}],
        # Every TLP of the entity is checked, not only the last one
        [
            {"definition_type": "TLP", "definition": "TLP:GREEN"},
            {"definition_type": "TLP", "definition": "TLP:CLEAR"},
        ],
    ],
)
def test_process_message_skips_entity_above_max_tlp(
    mock_opencti_connector_helper, object_marking
):
    """An entity with any TLP above the max TLP (clear) is never sent to RF."""
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    helper.send_stix2_bundle = MagicMock()
    connector = RFEnrichmentConnector(config=settings, helper=helper)
    connector.enrich_observable = MagicMock()

    message = connector._process_message(
        {
            "stix_objects": [],
            "enrichment_entity": {
                "entity_type": "IPv4-Addr",
                "standard_id": "ipv4-addr--1",
                "objectMarking": object_marking,
            },
        }
    )

    assert message.startswith("Do not send any data")
    assert message.endswith("which is greater than MAX TLP: (clear)")
    connector.enrich_observable.assert_not_called()
    # The original bundle is sent back, for playbooks
    helper.send_stix2_bundle.assert_called_once()


def _connector_enriching_with(error):
    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    helper.send_stix2_bundle = MagicMock()
    connector = RFEnrichmentConnector(config=settings, helper=helper)
    connector.enrich_observable = MagicMock(side_effect=error)
    data = {
        "stix_objects": [],
        "enrichment_entity": {
            "entity_type": "IPv4-Addr",
            "standard_id": "ipv4-addr--1",
            "objectMarking": [],
        },
    }
    return connector, helper, data


def test_process_message_reports_an_unknown_entity_as_a_message(
    mock_opencti_connector_helper,
):
    """RF having no data for the entity is not a failure, the original bundle goes back."""
    connector, helper, data = _connector_enriching_with(DataNotFoundError("no data"))

    assert connector._process_message(data) == "no data"
    helper.send_stix2_bundle.assert_called_once()


def test_process_message_raises_a_provider_error(mock_opencti_connector_helper):
    """An API failure is raised for pycti, and the original bundle goes back."""
    connector, helper, data = _connector_enriching_with(ProviderApiServerError("down"))

    with pytest.raises(ProviderApiServerError):
        connector._process_message(data)
    helper.send_stix2_bundle.assert_called_once()
