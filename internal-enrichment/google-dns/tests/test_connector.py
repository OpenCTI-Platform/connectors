import json
from unittest.mock import MagicMock

import pytest
from pycti import OpenCTIConnectorHelper
from src.connector.connector import GoogleDNSConnector
from stix2 import DomainName

DOMAIN = {
    "standard_id": "domain-name--5ab2a5b1-2b9a-5b7f-9b1c-2f4f5c3f8a11",
    "observable_value": "example.com",
}
STIX_OBJECTS = [
    {
        "type": "domain-name",
        "spec_version": "2.1",
        "id": DOMAIN["standard_id"],
        "value": "example.com",
        "x_opencti_score": 80,
    }
]


@pytest.fixture
def connector():
    connector = GoogleDNSConnector(config=MagicMock(), helper=MagicMock())
    connector.helper.stix2_create_bundle.return_value = "original bundle"
    # pycti sets the playbook data on the helper for a playbook message
    connector.helper.playbook = {"step_id": "step"}
    connector.dns_client = MagicMock()
    for record_type in ("ns", "a", "cname", "mx", "txt"):
        getattr(connector.dns_client, record_type).return_value = []
    return connector


@pytest.fixture
def playbook_connector(connector):
    """A connector in a playbook run, with the bundle functions of pycti."""
    for name in ("stix2_create_bundle", "stix2_deduplicate_objects"):
        setattr(connector.helper, name, getattr(OpenCTIConnectorHelper, name))
    return connector


def _sent_objects(connector):
    """Return the objects of the only bundle that was sent."""
    connector.helper.send_stix2_bundle.assert_called_once()
    return json.loads(connector.helper.send_stix2_bundle.call_args.args[0])["objects"]


def _message(**kwargs):
    return {
        "enrichment_entity": DOMAIN,
        "stix_objects": STIX_OBJECTS,
        **kwargs,
    }


def test_successful_enrichment_sends_a_bundle_per_record_type(connector):
    connector.helper.playbook = None
    connector.dns_client.ns.return_value = ["ns1.example.com"]
    connector.dns_client.a.return_value = ["93.184.216.34"]

    assert connector._process_message(_message()) == "Done"

    assert connector.helper.send_stix2_bundle.call_count == 2


def test_failing_query_is_raised_with_its_message(connector):
    connector.dns_client.ns.side_effect = ConnectionError("dns.google.com unreachable")

    with pytest.raises(ConnectionError, match="dns.google.com unreachable"):
        connector._process_message(_message())


def test_other_record_types_are_still_sent_before_the_error_is_raised(connector):
    connector.helper.playbook = None
    connector.dns_client.ns.side_effect = ConnectionError("dns.google.com unreachable")
    connector.dns_client.a.return_value = ["93.184.216.34"]

    with pytest.raises(ConnectionError):
        connector._process_message(_message())

    connector.helper.send_stix2_bundle.assert_called_once()
    connector.helper.stix2_create_bundle.assert_not_called()


def test_playbook_failure_sends_the_original_objects_once_before_raising(
    playbook_connector,
):
    dns_client = playbook_connector.dns_client
    dns_client.ns.side_effect = ConnectionError("dns.google.com unreachable")
    dns_client.mx.side_effect = ConnectionError("other failure")

    with pytest.raises(ConnectionError, match="dns.google.com unreachable"):
        playbook_connector._process_message(_message())

    assert _sent_objects(playbook_connector) == STIX_OBJECTS


def test_enrichment_failure_does_not_send_the_original_objects(connector):
    connector.helper.playbook = None
    connector.dns_client.ns.side_effect = ConnectionError("dns.google.com unreachable")

    with pytest.raises(ConnectionError):
        connector._process_message(_message())

    connector.helper.send_stix2_bundle.assert_not_called()


def test_unexpected_error_is_raised_and_sends_the_original_objects(connector):
    connector.dns_client.ns.return_value = ["ns1.example.com"]
    connector._build_nameservers = MagicMock(side_effect=ValueError("bad objects"))

    with pytest.raises(ValueError, match="bad objects"):
        connector._process_message(_message())

    connector.helper.stix2_create_bundle.assert_called_once_with(STIX_OBJECTS)
    connector.helper.send_stix2_bundle.assert_called_once_with("original bundle")


@pytest.mark.parametrize("playbook", [None, {"step_id": "step"}])
def test_failed_send_is_raised_without_sending_again(playbook_connector, playbook):
    playbook_connector.helper.playbook = playbook
    playbook_connector.dns_client.ns.return_value = ["ns1.example.com"]
    playbook_connector.helper.send_stix2_bundle.side_effect = TimeoutError("timed out")

    with pytest.raises(TimeoutError, match="timed out"):
        playbook_connector._process_message(_message())

    playbook_connector.helper.send_stix2_bundle.assert_called_once()


def test_error_before_any_query_sends_the_original_objects(connector):
    with pytest.raises(KeyError):
        connector._process_message({"stix_objects": STIX_OBJECTS})

    connector.helper.send_stix2_bundle.assert_called_once_with("original bundle")


def test_playbook_run_sends_one_bundle_with_the_original_and_new_objects(
    playbook_connector,
):
    dns_client = playbook_connector.dns_client
    dns_client.ns.return_value = ["ns1.example.com"]
    dns_client.a.return_value = ["93.184.216.34"]
    dns_client.cname.return_value = ["www.example.com"]
    dns_client.mx.return_value = ["mail.example.com"]
    dns_client.txt.return_value = ["v=spf1 -all"]
    message = _message()

    assert playbook_connector._process_message(message) == "Done"

    objects = _sent_objects(playbook_connector)
    assert objects[0] == STIX_OBJECTS[0]
    assert [o["value"] for o in objects if "value" in o] == [
        "example.com",
        "ns1.example.com",
        "93.184.216.34",
        "www.example.com",
        "mail.example.com",
        "v=spf1 -all",
    ]
    assert len([o for o in objects if o["type"] == "relationship"]) == 5
    assert message["stix_objects"] == STIX_OBJECTS


def test_playbook_run_without_record_sends_the_original_objects(playbook_connector):
    assert playbook_connector._process_message(_message()) == "Done"

    assert _sent_objects(playbook_connector) == STIX_OBJECTS


def test_playbook_run_with_a_failed_query_sends_one_bundle_before_raising(
    playbook_connector,
):
    playbook_connector.dns_client.ns.side_effect = ConnectionError("unreachable")
    playbook_connector.dns_client.a.return_value = ["93.184.216.34"]
    playbook_connector.dns_client.mx.return_value = ["mail.example.com"]

    with pytest.raises(ConnectionError, match="unreachable"):
        playbook_connector._process_message(_message())

    values = [o["value"] for o in _sent_objects(playbook_connector) if "value" in o]
    assert values == ["example.com", "93.184.216.34", "mail.example.com"]


def test_playbook_run_keeps_the_original_object_of_the_domain(playbook_connector):
    # A record can point to the domain itself, and two records to the same host.
    domain_id = DomainName(value="example.com").id
    original = {**STIX_OBJECTS[0], "id": domain_id}
    playbook_connector.dns_client.ns.return_value = ["example.com", "h.example.com"]
    playbook_connector.dns_client.mx.return_value = ["example.com", "h.example.com"]

    playbook_connector._process_message(
        _message(
            enrichment_entity={**DOMAIN, "standard_id": domain_id},
            stix_objects=[original],
        )
    )

    objects = _sent_objects(playbook_connector)
    assert objects[0] == original
    assert len({o["id"] for o in objects}) == len(objects) == 3
