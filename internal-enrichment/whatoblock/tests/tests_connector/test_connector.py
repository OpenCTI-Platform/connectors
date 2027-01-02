"""Tests of the connector created in `src/main.py`, through its callback."""

import json
from copy import deepcopy
from unittest.mock import MagicMock, call, patch

import pytest
from conftest import NOW, message_data, settings_with
from connector import IPProcessor, WhatoblockConnector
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

    def prepare_message(
        *answers,
        playbook=False,
        draft_id="",
        whatoblock=None,
        validate_before_import=False,
        force_validation=False,
        **message_kwargs,
    ):
        helper = MagicMock()
        helper.playbook = {"playbook_id": "p"} if playbook else None
        # pycti sets the draft of the message on the helper before the callback
        helper.draft_id = draft_id
        helper.connect_validate_before_import = validate_before_import
        helper.force_validation = force_validation
        helper.stix2_create_bundle.side_effect = (
            OpenCTIConnectorHelper.stix2_create_bundle
        )
        helper.sent = []
        helper.send_stix2_bundle.side_effect = lambda bundle, **_: helper.sent.append(
            json.loads(bundle)
        )
        processor = IPProcessor()
        connector = WhatoblockConnector(
            settings=settings_with(whatoblock or {}), processor=processor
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
    connector = WhatoblockConnector(settings=settings_with({}), processor=IPProcessor())
    assert isinstance(connector, InternalEnrichmentConnector)
    assert connector.settings.connector.scope == ["IPv4-Addr", "IPv6-Addr"]


def test_connector_refuses_a_scope_without_processor():
    with pytest.raises(ConfigValidationError):
        WhatoblockConnector(
            settings=settings_with({}, {"scope": "IPv4-Addr,Domain-Name"}),
            processor=IPProcessor(),
        )


def test_enriched_address_replaces_the_original_in_one_bundle(run):
    _, sent, data, _ = run("malicious-203.0.113.96.json", ip="203.0.113.96")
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
    outcome, sent, _, _ = run("not_seen-192.0.2.129.json", ip="192.0.2.129")
    assert sent == []
    assert outcome == "No enrichment data found"


def test_not_seen_in_a_playbook_passes_the_bundle_on(run):
    _, sent, data, _ = run("not_seen-192.0.2.129.json", ip="192.0.2.129", playbook=True)
    assert [b["objects"] for b in sent] == [data["stix_objects"]]


def test_failed_lookup_fails_the_work(run):
    with pytest.raises(DataRetrievalError, match="401 unauthorized"):
        run("error-401.json", ip="203.0.113.96")


def test_failed_lookup_in_a_playbook_passes_the_bundle_on_and_fails(prepare):
    connector, helper, data, _ = prepare(
        "error-401.json", ip="203.0.113.96", playbook=True
    )
    with pytest.raises(DataRetrievalError, match="401 unauthorized"):
        connector.callback(data)
    assert [b["objects"] for b in helper.sent] == [data["stix_objects"]]


def test_observable_above_max_tlp_is_not_sent(run):
    outcome, sent, _, api = run(ip="203.0.113.96", markings=("TLP:RED",))
    assert api.paths == []
    assert sent == []
    assert "not allowed" in outcome


def test_network_value_is_skipped_with_its_reason(run):
    outcome, sent, _, api = run(ip="198.51.100.0/24")
    assert api.paths == []
    assert sent == []
    assert outcome == "'198.51.100.0/24' is not a single IP address, nothing sent"


def test_network_value_in_a_playbook_passes_the_bundle_on(run):
    _, sent, data, api = run(ip="198.51.100.0/24", playbook=True)
    assert api.paths == []
    assert [b["objects"] for b in sent] == [data["stix_objects"]]


AUTHOR_ID = build_author().id
OTHER_AUTHOR_ID = "identity--00000000-0000-4000-8000-000000000000"
SCO_EXTENSION = "extension-definition--f93e2c80-4231-4f9a-af8b-95c9bd566a82"


def with_labels(data, *labels):
    """The message with `labels` on the observable, in OpenCTI and in its STIX bundle.

    OpenCTI puts the labels of an observable in its SCO extension.
    """
    data["enrichment_entity"]["objectLabel"] = [
        {"id": f"label-{v}", "value": v} for v in labels
    ]
    for obj in data["stix_objects"]:
        if obj["id"] == data["stix_entity"]["id"]:
            obj.setdefault("extensions", {})[SCO_EXTENSION] = {
                "extension_type": "property-extension",
                "labels": list(labels),
            }
    return data


def indicator_of(ip, author):
    return {
        "id": "indicator-internal-id",
        "standard_id": Indicator.generate_id(f"[ipv4-addr:value = '{ip}']"),
        "revoked": False,
        "createdBy": {"standard_id": author},
    }


def sent_address(bundle, data):
    return next(o for o in bundle["objects"] if o["id"] == data["stix_entity"]["id"])


def sent_labels(address):
    """The labels of an observable, wherever the bundle puts them."""
    labels = set(address.get("labels") or []) | set(
        address.get("x_opencti_labels") or []
    )
    for extension in (address.get("extensions") or {}).values():
        labels |= set(extension.get("labels") or [])
    return sorted(labels)


def draft_calls(opencti_api):
    return [c for c in opencti_api.mock_calls if c[0] == "set_draft_id"]


def test_earlier_results_are_updated_in_the_draft_of_the_message(prepare, opencti_api):
    opencti_api.indicator.read.return_value = indicator_of("198.51.100.165", AUTHOR_ID)
    connector, helper, data, _ = prepare(
        "suspicious-198.51.100.165.json", ip="198.51.100.165", draft_id="draft-1"
    )
    with_labels(data, "whatoblock:malicious")
    connector.callback(data)

    names = [c[0] for c in opencti_api.mock_calls]
    first_write = names.index("stix_cyber_observable.remove_label")
    assert names.index("set_draft_id") < names.index("indicator.read")
    assert names.index("set_draft_id") < first_write
    assert names.index("stix_domain_object.update_field") > first_write
    assert draft_calls(opencti_api) == [
        call.set_draft_id("draft-1"),
        call.set_draft_id(""),
    ]
    assert names[-1] == "set_draft_id"


def test_live_message_reads_and_updates_live_knowledge(prepare, opencti_api):
    connector, _, data, _ = prepare(
        "suspicious-198.51.100.165.json", ip="198.51.100.165", draft_id=None
    )
    connector.callback(with_labels(data, "whatoblock:malicious"))
    assert draft_calls(opencti_api) == [call.set_draft_id(""), call.set_draft_id("")]


def test_draft_is_left_after_a_failed_lookup(prepare, opencti_api):
    connector, _, data, _ = prepare(
        "error-401.json", ip="203.0.113.96", draft_id="draft-1"
    )
    with pytest.raises(DataRetrievalError):
        connector.callback(data)
    assert draft_calls(opencti_api) == [
        call.set_draft_id("draft-1"),
        call.set_draft_id(""),
    ]


def test_malicious_with_an_indicator_of_another_author_leaves_it_out(run, opencti_api):
    opencti_api.indicator.read.return_value = indicator_of(
        "203.0.113.96", OTHER_AUTHOR_ID
    )
    _, sent, data, _ = run("malicious-203.0.113.96.json", ip="203.0.113.96")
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


def test_not_seen_in_a_playbook_passes_the_address_on_without_our_labels(
    prepare, opencti_api
):
    connector, helper, data, _ = prepare(
        "not_seen-192.0.2.129.json", ip="192.0.2.129", playbook=True
    )
    with_labels(data, "whatoblock:suspicious", "whatoblock:scanning", "apt-x")
    received = deepcopy(data)
    connector.callback(data)

    assert opencti_api.stix_cyber_observable.remove_label.call_count == 2
    [bundle] = helper.sent
    assert len(bundle["objects"]) == len(data["stix_objects"])
    assert sent_labels(sent_address(bundle, data)) == ["apt-x"]
    # The message itself is not changed
    assert data == received


def test_not_seen_in_a_playbook_without_our_labels_passes_the_bundle_on(run):
    _, sent, data, _ = run("not_seen-192.0.2.129.json", ip="192.0.2.129", playbook=True)
    assert [b["objects"] for b in sent] == [data["stix_objects"]]


def test_not_seen_in_a_playbook_keeps_our_labels_when_updates_are_off(prepare):
    connector, helper, data, _ = prepare(
        "not_seen-192.0.2.129.json",
        ip="192.0.2.129",
        playbook=True,
        whatoblock={"update_earlier_results": False},
    )
    with_labels(data, "whatoblock:suspicious", "apt-x")
    connector.callback(data)
    assert [b["objects"] for b in helper.sent] == [data["stix_objects"]]


def test_verdict_drop_in_a_playbook_passes_the_new_labels_on_only(prepare):
    connector, helper, data, _ = prepare(
        "suspicious-198.51.100.165.json", ip="198.51.100.165", playbook=True
    )
    with_labels(data, "whatoblock:malicious", "whatoblock:c2_download")
    received = deepcopy(data)
    connector.callback(data)

    [bundle] = helper.sent
    assert sent_labels(sent_address(bundle, data)) == [
        "whatoblock:malicious_earlier",
        "whatoblock:scanning",
        "whatoblock:suspicious",
    ]
    assert data == received


@pytest.mark.parametrize(
    "flag", [{"validate_before_import": True}, {"force_validation": True}]
)
def test_bundle_for_validation_updates_nothing_through_the_api(
    prepare, opencti_api, flag
):
    opencti_api.indicator.read.return_value = indicator_of("192.0.2.129", AUTHOR_ID)
    connector, helper, data, _ = prepare(
        "not_seen-192.0.2.129.json", ip="192.0.2.129", **flag
    )
    with_labels(data, "whatoblock:suspicious")
    connector.callback(data)
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()
    opencti_api.stix_domain_object.update_field.assert_not_called()
    opencti_api.stix_domain_object.remove_label.assert_not_called()


def test_bundle_for_validation_still_leaves_out_a_foreign_indicator(run, opencti_api):
    opencti_api.indicator.read.return_value = indicator_of(
        "203.0.113.96", OTHER_AUTHOR_ID
    )
    _, sent, _, _ = run(
        "malicious-203.0.113.96.json", ip="203.0.113.96", validate_before_import=True
    )
    [bundle] = sent
    assert "indicator" not in {o["type"] for o in bundle["objects"]}
    opencti_api.stix_domain_object.update_field.assert_not_called()


def test_validation_in_a_draft_updates_the_draft(prepare, opencti_api):
    opencti_api.indicator.read.return_value = indicator_of("192.0.2.129", AUTHOR_ID)
    connector, _, data, _ = prepare(
        "not_seen-192.0.2.129.json",
        ip="192.0.2.129",
        draft_id="draft-1",
        validate_before_import=True,
    )
    with_labels(data, "whatoblock:suspicious")
    connector.callback(data)
    opencti_api.stix_cyber_observable.remove_label.assert_called_once()
    opencti_api.stix_domain_object.update_field.assert_called_once()


def test_direct_updates_are_allowed_again_after_a_message_for_validation(
    prepare, opencti_api
):
    connector, _, data, _ = prepare(
        "not_seen-192.0.2.129.json", ip="192.0.2.129", force_validation=True
    )
    connector.callback(data)
    assert connector.processor.earlier_results.direct_updates is True


def test_playbook_with_validation_passes_our_labels_on(prepare, opencti_api):
    """No label came off through the API, so none is dropped from the bundle."""
    connector, helper, data, _ = prepare(
        "not_seen-192.0.2.129.json",
        ip="192.0.2.129",
        playbook=True,
        validate_before_import=True,
    )
    with_labels(data, "whatoblock:suspicious", "apt-x")
    connector.callback(data)
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()
    assert [b["objects"] for b in helper.sent] == [data["stix_objects"]]
