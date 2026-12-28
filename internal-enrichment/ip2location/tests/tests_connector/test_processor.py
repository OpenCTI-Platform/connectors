from unittest.mock import MagicMock

import pytest
import requests
from conftest import build_message
from connector import IP2LocationProcessor
from connectors_sdk import ApiRateLimitError
from connectors_sdk.exceptions.error import DataRetrievalError
from ip2location_client import IPGeolocation
from pycti import Identity as PyctiIdentity
from pycti import Location as PyctiLocation
from pycti import StixCoreRelationship
from tests_connector.mock_responses import (
    FREE_PLAN_RESPONSE,
    SECURITY_PLAN_RESPONSE,
    STARTER_PLAN_RESPONSE,
    UNKNOWN_RESPONSE,
)


@pytest.fixture
def processor(settings) -> IP2LocationProcessor:
    processor = IP2LocationProcessor()
    processor.inject_dependencies(settings=settings)
    processor.post_init()
    processor.client = MagicMock()
    return processor


def to_stix(objects) -> list[dict]:
    return [dict(obj.to_stix2_object()) for obj in objects]


def by_type(stix_objects, stix_type) -> list[dict]:
    return [obj for obj in stix_objects if obj["type"] == stix_type]


def prop(obj, name):
    """Read a property, set top-level on SDOs and as `x_opencti_` on observables."""
    return obj.get(name, obj.get(f"x_opencti_{name}"))


def relationships(stix_objects, relationship_type) -> list[tuple[str, str]]:
    return [
        (obj["source_ref"], obj["target_ref"])
        for obj in by_type(stix_objects, "relationship")
        if obj["relationship_type"] == relationship_type
    ]


def transform(processor, response, message):
    return to_stix(processor.transform(IPGeolocation.model_validate(response), message))


# collect()


def test_collect_looks_up_a_public_ip(processor, ipv4_message):
    processor.client.get_ip_geolocation.return_value = "data"

    assert processor.collect(ipv4_message) == "data"
    processor.client.get_ip_geolocation.assert_called_once_with("8.8.8.8")


def test_collect_accepts_a_single_ip_cidr(processor):
    processor.collect(build_message("8.8.8.8/32"))

    processor.client.get_ip_geolocation.assert_called_once_with("8.8.8.8")


@pytest.mark.parametrize(
    "value, entity_type",
    [
        ("10.0.0.1", "IPv4-Addr"),
        ("192.168.1.10", "IPv4-Addr"),
        ("127.0.0.1", "IPv4-Addr"),
        ("169.254.1.1", "IPv4-Addr"),
        ("100.64.0.1", "IPv4-Addr"),
        ("192.0.2.1", "IPv4-Addr"),
        ("224.0.0.1", "IPv4-Addr"),
        ("0.0.0.0", "IPv4-Addr"),
        ("255.255.255.255", "IPv4-Addr"),
        ("::1", "IPv6-Addr"),
        ("fe80::1", "IPv6-Addr"),
        ("fd00::1", "IPv6-Addr"),
        ("2001:db8::1", "IPv6-Addr"),
        ("ff02::1", "IPv6-Addr"),
    ],
)
def test_collect_skips_private_and_reserved_ips_without_calling_the_api(
    processor, value, entity_type
):
    assert processor.collect(build_message(value, entity_type)) is None
    processor.client.get_ip_geolocation.assert_not_called()


def test_collect_skips_networks_without_calling_the_api(processor):
    assert processor.collect(build_message("8.8.8.0/24")) is None
    processor.client.get_ip_geolocation.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [ApiRateLimitError("Quota exceeded"), requests.ConnectionError("Down")],
)
def test_collect_raises_a_data_retrieval_error_on_api_failure(
    processor, ipv4_message, error
):
    processor.client.get_ip_geolocation.side_effect = error

    with pytest.raises(DataRetrievalError):
        processor.collect(ipv4_message)


# transform()


def test_transform_returns_nothing_without_data(processor, ipv4_message):
    assert processor.transform(None, ipv4_message) == []


def test_free_plan_gives_country_city_and_asn(processor, ipv4_message):
    stix_objects = transform(processor, FREE_PLAN_RESPONSE, ipv4_message)
    ip_id = ipv4_message.stix_entity.id

    [ip] = by_type(stix_objects, "ipv4-addr")
    assert ip["id"] == ip_id
    assert "labels" not in ip and "x_opencti_labels" not in ip
    assert "object_marking_refs" not in ip
    assert (
        prop(ip, "external_references")[0]["url"]
        == "https://www.ip2location.io/8.8.8.8"
    )

    [country] = [o for o in by_type(stix_objects, "location") if "country" in o]
    assert country["name"] == "United States"
    assert country["x_opencti_aliases"] == ["US"]
    assert country["id"] == PyctiLocation.generate_id(
        name="United States", x_opencti_location_type="Country"
    )

    [city] = [o for o in by_type(stix_objects, "location") if "city" in o]
    assert city["name"] == "Mountain View"
    assert city["latitude"] == 37.38605
    assert city["longitude"] == -122.08385

    [autonomous_system] = by_type(stix_objects, "autonomous-system")
    assert autonomous_system["number"] == 15169
    assert autonomous_system["name"] == "Google LLC"

    assert sorted(relationships(stix_objects, "located-at")) == sorted(
        [(ip_id, country["id"]), (ip_id, city["id"]), (city["id"], country["id"])]
    )
    assert relationships(stix_objects, "belongs-to") == [
        (ip_id, autonomous_system["id"])
    ]
    # No ISP on the Free plan
    assert not [
        o
        for o in by_type(stix_objects, "identity")
        if o["identity_class"] == "organization" and o["name"] != "IP2Location.io"
    ]


def test_marking_is_only_applied_to_relationships_and_note(processor, ipv4_message):
    stix_objects = transform(processor, STARTER_PLAN_RESPONSE, ipv4_message)
    [marking] = by_type(stix_objects, "marking-definition")

    for obj in stix_objects:
        if obj["type"] in ("relationship", "note"):
            assert obj["object_marking_refs"] == [marking["id"]]
        else:
            assert "object_marking_refs" not in obj, obj["type"]


def test_author_is_set_on_created_objects(processor, ipv4_message):
    stix_objects = transform(processor, STARTER_PLAN_RESPONSE, ipv4_message)
    author_id = PyctiIdentity.generate_id(
        identity_class="organization", name="IP2Location.io"
    )

    for obj in stix_objects:
        if obj["type"] in ("marking-definition", "ipv4-addr") or obj["id"] == author_id:
            continue
        assert prop(obj, "created_by_ref") == author_id, obj["type"]


def test_starter_plan_adds_isp_and_hosting_label(processor, ipv4_message):
    stix_objects = transform(processor, STARTER_PLAN_RESPONSE, ipv4_message)

    [ip] = by_type(stix_objects, "ipv4-addr")
    assert ip["x_opencti_labels"] == ["hosting"]

    [isp] = [o for o in by_type(stix_objects, "identity") if o["name"] == "Google LLC"]
    assert isp["identity_class"] == "organization"
    assert relationships(stix_objects, "related-to") == [
        (ipv4_message.stix_entity.id, isp["id"])
    ]


def test_free_plan_is_proxy_gives_a_proxy_label(processor, ipv4_message):
    response = {**FREE_PLAN_RESPONSE, "is_proxy": True}

    [ip] = by_type(transform(processor, response, ipv4_message), "ipv4-addr")

    assert ip["x_opencti_labels"] == ["proxy"]


def test_security_plan_maps_proxy_flags_and_note(processor):
    message = build_message("1.220.90.178")
    stix_objects = transform(processor, SECURITY_PLAN_RESPONSE, message)

    [ip] = by_type(stix_objects, "ipv4-addr")
    # Flags of the proxy object, not the generic `is_proxy`
    assert ip["x_opencti_labels"] == ["vpn", "spammer"]

    [country] = [o for o in by_type(stix_objects, "location") if "country" in o]
    assert country["name"] == "Korea, Republic of"
    assert country["x_opencti_aliases"] == ["KR"]

    [note] = by_type(stix_objects, "note")
    assert note["object_refs"] == [message.stix_entity.id]
    assert "| Proxy type | VPN |" in note["content"]
    assert "| Proxy provider | Windscribe |" in note["content"]
    assert "| Fraud score (0-99) | 99 |" in note["content"]
    assert "Threat" not in note["content"]  # `-` is skipped


def test_unknown_values_are_skipped(processor, ipv6_message):
    stix_objects = transform(processor, UNKNOWN_RESPONSE, ipv6_message)

    assert by_type(stix_objects, "ipv6-addr")[0]["id"] == ipv6_message.stix_entity.id
    assert not by_type(stix_objects, "location")
    assert not by_type(stix_objects, "autonomous-system")
    assert not by_type(stix_objects, "relationship")


def test_non_iso_country_code_is_skipped(processor, ipv4_message):
    response = {**FREE_PLAN_RESPONSE, "country_code": "ZZ"}
    stix_objects = transform(processor, response, ipv4_message)

    assert not [o for o in by_type(stix_objects, "location") if "country" in o]
    # The city is still created, without a link to a country
    [city] = [o for o in by_type(stix_objects, "location") if "city" in o]
    assert relationships(stix_objects, "located-at") == [
        (ipv4_message.stix_entity.id, city["id"])
    ]


def test_ids_are_deterministic(processor, ipv4_message):
    first = transform(processor, STARTER_PLAN_RESPONSE, ipv4_message)
    second = transform(processor, STARTER_PLAN_RESPONSE, ipv4_message)

    assert [o["id"] for o in first] == [o["id"] for o in second]
    [relationship] = [
        o
        for o in by_type(first, "relationship")
        if o["relationship_type"] == "belongs-to"
    ]
    assert relationship["id"] == StixCoreRelationship.generate_id(
        "belongs-to",
        relationship["source_ref"],
        relationship["target_ref"],
    )


def test_labels_and_note_can_be_disabled(settings, ipv4_message):
    config = settings.ip2location.model_copy(
        update={"create_labels": False, "create_note": False}
    )
    processor = IP2LocationProcessor()
    processor.inject_dependencies(
        settings=settings.model_copy(update={"ip2location": config})
    )
    processor.post_init()

    stix_objects = transform(processor, SECURITY_PLAN_RESPONSE, ipv4_message)

    assert "x_opencti_labels" not in by_type(stix_objects, "ipv4-addr")[0]
    assert not by_type(stix_objects, "note")


def test_ipv6_keeps_the_address_as_looked_up(processor, ipv6_message):
    # The API returns IPv6 addresses expanded
    response = {
        **FREE_PLAN_RESPONSE,
        "ip": "2001:4860:4860:0000:0000:0000:0000:8888",
        "region_name": "California",
    }
    stix_objects = transform(processor, response, ipv6_message)

    [ip] = by_type(stix_objects, "ipv6-addr")
    assert ip["id"] == ipv6_message.stix_entity.id
    assert (
        prop(ip, "external_references")[0]["url"]
        == "https://www.ip2location.io/2001:4860:4860::8888"
    )
    [note] = by_type(stix_objects, "note")
    assert note["abstract"] == "IP2Location.io details of 2001:4860:4860::8888"


def test_note_only_shows_unlabelled_proxy_flags_when_set(processor):
    message = build_message("1.220.90.178")
    stix_objects = transform(processor, SECURITY_PLAN_RESPONSE, message)

    [note] = by_type(stix_objects, "note")
    assert "Enterprise private network" not in note["content"]
    assert "Web crawler" not in note["content"]
