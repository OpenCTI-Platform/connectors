import pytest
from connector import ConnectorSettings
from connector.enrichment_processors import IPProcessor
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector
from pycti import OpenCTIConnectorHelper


def test_connector_settings_is_instantiated(settings):
    assert isinstance(settings, ConnectorSettings)
    assert isinstance(settings.to_helper_config(), dict)


def test_opencti_connector_helper_is_instantiated(
    mock_opencti_connector_helper, settings
):
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())

    assert helper.connect_id == "connector-id"
    assert helper.connect_scope == "IPv4-Addr,IPv6-Addr"


def test_connector_is_instantiated(mock_opencti_connector_helper, settings):
    processor = IPProcessor()

    connector = InternalEnrichmentConnector(
        settings=settings, enrichment_processors=[processor]
    )
    connector._init_dependencies()

    assert connector.settings == settings
    assert processor.client._base_url == "https://test.com"


def test_connector_refuses_a_scope_without_processor(settings):
    connector_config = settings.connector.model_copy(
        update={"scope": ["IPv4-Addr", "Domain-Name"]}
    )
    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=settings.model_copy(update={"connector": connector_config}),
            enrichment_processors=[IPProcessor()],
        )
