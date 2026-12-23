"""Tests for turning graph rows into nodes."""

import pytest
from conftest import neighbour
from connector.result_parser import (
    invalid_hostname,
    is_valid_domain_name,
    parse_asn,
    translate_neighbour,
)


@pytest.mark.parametrize(
    ("label", "name", "stix_type", "properties"),
    [
        ("IPV4", "192.0.2.1", "ipv4-addr", {"value": "192.0.2.1"}),
        ("IPV6", "2001:db8::1", "ipv6-addr", {"value": "2001:db8::1"}),
        ("HOSTNAME", "a.example.com", "domain-name", {"value": "a.example.com"}),
        ("EMAIL", "x@example.com", "email-addr", {"value": "x@example.com"}),
        ("COUNTRY", "us", "location", {"country": "US"}),
        (
            "ORGANIZATION",
            "Example Inc",
            "identity",
            {"name": "Example Inc", "identity_class": "organization"},
        ),
    ],
)
def test_translates_each_mapped_label(label, name, stix_type, properties):
    node = translate_neighbour(neighbour("X", label, name))
    assert node["type"] == stix_type
    assert node["properties"] == properties


def test_node_id_depends_on_the_value_only():
    # Two lookups can be answered by servers with different node ids.
    first = translate_neighbour(neighbour("A", "IPV4", "192.0.2.1", nodeId="1"))
    second = translate_neighbour(neighbour("B", "IPV4", "192.0.2.1", nodeId="9"))
    assert first["id"] == second["id"] == "ipv4-addr:192.0.2.1"


@pytest.mark.parametrize(
    ("name", "stix_type"), [("8.8.4.4", "ipv4-addr"), ("2001:db8::1", "ipv6-addr")]
)
def test_ip_stored_as_hostname_becomes_an_ip(name, stix_type):
    row = neighbour("RESOLVES_TO", "HOSTNAME", name)
    assert translate_neighbour(row)["type"] == stix_type
    assert invalid_hostname(row) is None


def test_asn_takes_its_operator_as_name():
    node = translate_neighbour(neighbour("X", "ASN", "AS15169", orgName="Google LLC"))
    assert node["properties"] == {"number": 15169, "name": "Google LLC"}
    unnamed = translate_neighbour(neighbour("X", "ASN", "AS64500", orgName=None))
    assert unnamed["properties"] == {"number": 64500}


@pytest.mark.parametrize(
    ("display_name", "city", "country"),
    [
        ("Mountain View, US", "Mountain View", "US"),
        ("San Francisco (South Beach), US", "San Francisco", "US"),
        ("Berlin (Charlottenburg-Wilmersdorf), DE", "Berlin", "DE"),
    ],
)
def test_city_reads_the_display_name(display_name, city, country):
    # A CITY's ``name`` is a GeoNames key such as "geoname:2950159".
    node = translate_neighbour(
        neighbour("LOCATED_IN", "CITY", "geoname:1", displayName=display_name)
    )
    assert node["properties"] == {
        "city": city,
        "country": country,
        "name": f"{city}, {country}",
    }


@pytest.mark.parametrize("display_name", [None, "", "Atlantis"])
def test_city_without_a_readable_name_is_dropped(display_name):
    row = neighbour("LOCATED_IN", "CITY", "geoname:1", displayName=display_name)
    assert translate_neighbour(row) is None


def test_registrar_id_and_name_resolve_to_one_identity():
    by_id = translate_neighbour(neighbour("HAS_REGISTRAR", "REGISTRAR", "iana:292"))
    assert by_id["properties"]["name"] == "MarkMonitor Inc."
    by_name = translate_neighbour(
        neighbour("PREV_REGISTRAR", "REGISTRAR", "registrar:MarkMonitor Inc.")
    )
    assert by_name["id"] == by_id["id"]


@pytest.mark.parametrize(
    "row",
    [
        neighbour("BELONGS_TO", "PREFIX", "192.0.2.0/24"),
        neighbour("X", "HOSTNAME", None),
        neighbour("X", "HOSTNAME", ["list"]),
        neighbour("X", "ASN", "not-an-asn"),
        neighbour("X", "HOSTNAME", "_dmarc.example.com"),
        "not a row",
    ],
)
def test_unusable_rows_are_dropped(row):
    assert translate_neighbour(row) is None


def test_invalid_hostname_reports_only_names_opencti_rejects():
    assert (
        invalid_hostname(neighbour("X", "HOSTNAME", "_spf.example.com"))
        == "_spf.example.com"
    )
    assert invalid_hostname(neighbour("X", "HOSTNAME", "ok.example.com")) is None
    assert invalid_hostname(neighbour("X", "PREFIX", "_x")) is None


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("example.com", True),
        ("xn--bcher-kva.example", True),
        ("a" * 64 + ".com", False),
        ("-a.com", False),
        ("a-.com", False),
        ("example.com.", False),
        ("a..com", False),
        ("bücher.example", False),
        ("", False),
        ("a." * 127 + "com", False),
    ],
)
def test_domain_name_validation(value, valid):
    assert is_valid_domain_name(value) is valid


@pytest.mark.parametrize(
    ("name", "number"), [("AS15169", 15169), ("as1", 1), ("15169", None), (None, None)]
)
def test_parse_asn(name, number):
    assert parse_asn(name) == number
