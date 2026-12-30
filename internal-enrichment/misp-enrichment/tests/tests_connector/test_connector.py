"""The whole flow, through `InternalEnrichmentConnector.callback()` with a mocked helper."""

import json
from unittest.mock import MagicMock, patch

import pytest
from conftest import build_settings
from connector.enrichment_processors import MispProcessor
from connector.misp_client import MispMatch
from connectors_sdk import InternalEnrichmentConnector
from connectors_sdk.models import IPV4Address
from pycti import OpenCTIConnectorHelper

PATCH_HELPER = "connectors_sdk.connectors.internal_enrichment.internal_enrichment_connector.OpenCTIConnectorHelper"
IP_ID = IPV4Address(value="1.2.3.4").id


@pytest.fixture
def helper() -> MagicMock:
    helper = MagicMock()
    helper.playbook = None
    helper.stix2_create_bundle.side_effect = OpenCTIConnectorHelper.stix2_create_bundle
    return helper


def _connector(helper: MagicMock, matches: list[MispMatch]):
    processor = MispProcessor()
    connector = InternalEnrichmentConnector(
        settings=build_settings(import_events=True),
        enrichment_processors=[processor],
    )
    with patch(PATCH_HELPER, return_value=helper):
        connector._init_dependencies()
    processor.client = MagicMock()
    processor.client.search.return_value = matches
    return connector, processor


def _data(marking: dict | None = None) -> dict:
    entity = {"type": "ipv4-addr", "id": IP_ID, "value": "1.2.3.4"}
    return {
        "event_type": "INTERNAL_ENRICHMENT",
        "entity_id": IP_ID,
        "entity_type": "IPv4-Addr",
        "enrichment_entity": {
            "id": "opencti-id",
            "entity_type": "IPv4-Addr",
            "objectMarking": [marking] if marking else [],
        },
        "stix_entity": entity,
        "stix_objects": [dict(entity)],
    }


def test_enriched_entity_replaces_the_original_in_the_bundle(helper):
    match = MispMatch(
        event={"id": "10", "info": "Event 10", "date": "2026-03-01"},
        attributes=[{"id": "1", "event_id": "10", "value": "1.2.3.4"}],
    )
    connector, _ = _connector(helper, [match])

    connector.callback(_data())

    helper.send_stix2_bundle.assert_called_once()
    objects = json.loads(helper.send_stix2_bundle.call_args.args[0])["objects"]
    [ip] = [obj for obj in objects if obj["id"] == IP_ID]
    assert [
        reference["source_name"] for reference in ip["x_opencti_external_references"]
    ] == ["MISP Event #10"]
    assert sorted(obj["type"] for obj in objects) == [
        "identity",
        "ipv4-addr",
        "note",
        "report",
    ]


def test_entity_above_the_max_tlp_is_never_sent_to_misp(helper):
    connector, processor = _connector(helper, [])

    outcome = connector.callback(
        _data({"definition_type": "TLP", "definition": "TLP:RED"})
    )

    assert "TLP" in outcome
    processor.client.search.assert_not_called()
    helper.send_stix2_bundle.assert_not_called()
