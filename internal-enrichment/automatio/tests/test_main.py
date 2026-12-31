from unittest.mock import MagicMock

import pytest
from conftest import bundled_marking, message_data, stored_marking
from connector.enrichment_processors import PageProcessor
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector
from pycti import OpenCTIConnectorHelper
from tests_connector.fake_api import reply


@pytest.fixture
def connector(mock_opencti_connector_helper, settings) -> InternalEnrichmentConnector:
    connector = InternalEnrichmentConnector(
        settings=settings, enrichment_processors=[PageProcessor()]
    )
    connector._init_dependencies()
    connector._helper.send_stix2_bundle = MagicMock()
    return connector


def test_opencti_connector_helper_is_instantiated(
    mock_opencti_connector_helper, settings
):
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.connect_id == "connector-id"
    assert helper.connect_scope == "Url,Domain-Name,Hostname"


def test_connector_refuses_a_scope_without_processor(settings):
    config = settings.connector.model_copy(update={"scope": ["Url", "IPv4-Addr"]})
    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=settings.model_copy(update={"connector": config}),
            enrichment_processors=[PageProcessor()],
        )


def test_an_observable_is_enriched(connector, api):
    outcome = connector.callback(message_data("https://example.com"))

    assert outcome == "Entity enriched with 4 objects"
    (bundle,), _ = connector._helper.send_stix2_bundle.call_args
    assert bundle.count("automatio-screenshot-") == 1
    assert bundle.count('"type": "url"') == 1


def test_an_observable_above_the_max_tlp_is_never_sent(connector, api):
    outcome = connector.callback(
        message_data("https://example.com", stored=[stored_marking("TLP:AMBER")])
    )

    assert "TLP is not allowed" in outcome
    assert api.calls == []
    connector._helper.send_stix2_bundle.assert_not_called()


def test_a_playbook_gets_its_bundle_back_when_nothing_is_added(connector, api):
    connector._helper.playbook = {"id": "playbook"}
    api.read = api.picture = reply(400, {})
    connector.callback(message_data("https://no-such-site.com"))

    connector._helper.send_stix2_bundle.assert_called_once()


def test_a_playbook_gets_its_bundle_back_when_its_marking_is_stricter(connector, api):
    """A step before this one marked the observable: OpenCTI does not have it yet."""
    connector._helper.playbook = {"id": "playbook"}
    outcome = connector.callback(
        message_data(
            "https://example.com",
            stored=[stored_marking("TLP:CLEAR")],
            bundled=[bundled_marking("TLP:RED")],
        )
    )

    assert "TLP is not allowed" in outcome
    assert api.calls == []
    connector._helper.send_stix2_bundle.assert_called_once()
