"""Tests of the connector created in `src/main.py`, through its callback."""

import json
from unittest.mock import MagicMock, patch

import pytest
from conftest import NOW, message_data, settings_with
from connector import IPProcessor
from connector.converter import build_author
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector
from connectors_sdk.exceptions.error import DataRetrievalError
from pycti import Indicator, OpenCTIConnectorHelper

PATCH_HELPER = (
    "connectors_sdk.connectors.internal_enrichment.internal_enrichment_connector"
    ".OpenCTIConnectorHelper"
)
PATCH_API = "connector.enrichment_processors.ip_processor.OpenCTIApiClient"


@pytest.fixture
def prepare(make_client, opencti_api):
    """Start the connector with a mock helper, and build one message for it."""

    def prepare_message(*answers, playbook=False, **message_kwargs):
        helper = MagicMock()
        helper.playbook = {"playbook_id": "p"} if playbook else None
        helper.stix2_create_bundle.side_effect = (
            OpenCTIConnectorHelper.stix2_create_bundle
        )
        helper.sent = []
        helper.send_stix2_bundle.side_effect = lambda bundle, **_: helper.sent.append(
            json.loads(bundle)
        )
        processor = IPProcessor()
        connector = InternalEnrichmentConnector(
            settings=settings_with({}), enrichment_processors=[processor]
        )
        with patch(PATCH_HELPER, return_value=helper), patch(
            PATCH_API, return_value=opencti_api
        ):
            connector._init_dependencies()
        processor.client, api = make_client(*answers)
        processor.now = lambda: NOW
        data = message_data(**message_kwargs)
        if playbook:
            del data["event_type"]
        return connector, helper, data, api

    return prepare_message


@pytest.fixture
def run(prepare):
    """Hand the connector one message, return the outcome and the bundles sent."""

    def run_message(*answers, **kwargs):
        connector, helper, data, api = prepare(*answers, **kwargs)
        outcome = connector.callback(data)
        return outcome, helper.sent, data, api

    return run_message


def test_connector_accepts_the_default_scope():
    connector = InternalEnrichmentConnector(
        settings=settings_with({}), enrichment_processors=[IPProcessor()]
    )
    assert connector.settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]


def test_connector_refuses_a_scope_without_processor():
    with pytest.raises(ConfigValidationError):
        InternalEnrichmentConnector(
            settings=settings_with({}, {"scope": "IPv4-Addr,Domain-Name"}),
            enrichment_processors=[IPProcessor()],
        )


def test_enriched_address_replaces_the_original_in_one_bundle(run):
    _, sent, data, _ = run("malicious-222.140.182.96.json", ip="222.140.182.96")
    [bundle] = sent
    ips = [o for o in bundle["objects"] if o["id"] == data["stix_entity"]["id"]]
    assert len(ips) == 1
    assert ips[0]["x_opencti_score"] == 88
    assert {o["type"] for o in bundle["objects"]} == {
        "identity",
        "ipv4-addr",
        "autonomous-system",
        "location",
        "file",
        "indicator",
        "relationship",
    }


def test_not_seen_sends_nothing(run):
    outcome, sent, _, _ = run("not_seen-193.0.14.129.json", ip="193.0.14.129")
    assert sent == []
    assert outcome == "No enrichment data found"


def test_not_seen_in_a_playbook_passes_the_bundle_on(run):
    _, sent, data, _ = run(
        "not_seen-193.0.14.129.json", ip="193.0.14.129", playbook=True
    )
    assert [b["objects"] for b in sent] == [data["stix_objects"]]


def test_failed_lookup_fails_the_work(run):
    with pytest.raises(DataRetrievalError, match="401 unauthorized"):
        run("error-401.json", ip="222.140.182.96")


def test_failed_lookup_in_a_playbook_passes_the_bundle_on_and_fails(prepare):
    connector, helper, data, _ = prepare(
        "error-401.json", ip="222.140.182.96", playbook=True
    )
    with pytest.raises(DataRetrievalError, match="401 unauthorized"):
        connector.callback(data)
    assert [b["objects"] for b in helper.sent] == [data["stix_objects"]]


def test_observable_above_max_tlp_is_not_sent(run):
    outcome, sent, _, api = run(ip="222.140.182.96", markings=("TLP:RED",))
    assert api.paths == []
    assert sent == []
    assert "not allowed" in outcome


def test_network_value_is_skipped_with_its_reason(run):
    outcome, sent, _, api = run(ip="1.2.3.0/24")
    assert api.paths == []
    assert sent == []
    assert outcome == "'1.2.3.0/24' is not a single IP address, nothing sent"


def test_network_value_in_a_playbook_passes_the_bundle_on(run):
    _, sent, data, api = run(ip="1.2.3.0/24", playbook=True)
    assert api.paths == []
    assert [b["objects"] for b in sent] == [data["stix_objects"]]


AUTHOR_ID = build_author().id
OTHER_AUTHOR_ID = "identity--00000000-0000-4000-8000-000000000000"


def indicator_of(ip, author):
    return {
        "id": "indicator-internal-id",
        "standard_id": Indicator.generate_id(f"[ipv4-addr:value = '{ip}']"),
        "revoked": False,
        "createdBy": {"standard_id": author},
    }


def sent_address(bundle, data):
    return next(o for o in bundle["objects"] if o["id"] == data["stix_entity"]["id"])


def test_malicious_with_an_indicator_of_another_author_leaves_it_out(run, opencti_api):
    opencti_api.indicator.read.return_value = indicator_of(
        "222.140.182.96", OTHER_AUTHOR_ID
    )
    _, sent, data, _ = run("malicious-222.140.182.96.json", ip="222.140.182.96")
    [bundle] = sent
    types = {o["type"] for o in bundle["objects"]}
    assert "indicator" not in types
    assert "based-on" not in {
        o["relationship_type"] for o in bundle["objects"] if o["type"] == "relationship"
    }
    assert sent_address(bundle, data)["x_opencti_score"] == 88
    assert {"autonomous-system", "location", "file"} <= types
    opencti_api.stix_domain_object.update_field.assert_not_called()
    opencti_api.stix_domain_object.remove_label.assert_not_called()
