from connector import DomainProcessor
from connectors_sdk import InternalEnrichmentConnector


def test_connector_accepts_the_default_scope(connector_settings):
    connector = InternalEnrichmentConnector(
        settings=connector_settings, enrichment_processors=[DomainProcessor()]
    )
    assert connector.settings == connector_settings
