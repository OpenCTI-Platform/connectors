"""Tests for the Cypher the connector sends."""

import pytest
from connector import queries


def _all_queries(value="example.test"):
    ip = "192.0.2.1"
    return {
        "domain seed": queries.seed_query("Domain-Name", value),
        "ip seed": queries.seed_query("IPv4-Addr", ip),
        "asn seed": queries.seed_query("Autonomous-System", "AS64500"),
        "outbound": queries.domain_outbound_query(value),
        "inbound": queries.domain_inbound_query(value),
        "contacts": queries.domain_contacts_query(value),
        "links out": queries.domain_links_query(value, inbound=False),
        "links in": queries.domain_links_query(value, inbound=True),
        "count": queries.pivot_count_query(value, "CHILD_OF", inbound=True),
        "variants": queries.variants_query(value),
        "history": queries.dns_history_query("Domain-Name", value),
        "reverse history": queries.dns_history_query("IPv4-Addr", ip),
        "ip neighbours": queries.ip_neighbours_query("IPv4-Addr", ip),
        "ptr": queries.ip_reverse_dns_query("IPv6-Addr", "2001:db8::1"),
        "network": queries.ip_network_query("IPv4-Addr", ip),
        "static prefix": queries.ip_static_prefix_query("IPv4-Addr", ip),
        "asn neighbours": queries.asn_neighbours_query("AS64500"),
    }


@pytest.mark.parametrize("name", list(_all_queries()))
def test_query_never_returns_a_whole_node(name):
    # Whole nodes carry the deprecated ``nodeId`` key and node ids that differ
    # between servers. Every RETURN item must be a property or an expression.
    returned = _all_queries()[name].rsplit(" RETURN ", 1)[1].split(" LIMIT ")[0]
    assert {"n", "m", "r", "h"}.isdisjoint(
        item.strip().split(" ")[0] for item in returned.split(",")
    )


@pytest.mark.parametrize("name", list(_all_queries()))
def test_query_stays_within_two_hops(name):
    # A request without a plan may traverse two hops.
    query = _all_queries()[name]
    assert query.count("-[") <= 2


def test_every_value_is_escaped():
    for name, query in _all_queries('evil" }) DETACH').items():
        if "192.0.2.1" in query or "AS64500" in query or "2001:db8" in query:
            continue
        assert '"evil\\" }) DETACH"' in query, name


def test_empty_value_is_refused():
    with pytest.raises(ValueError):
        queries.seed_query("Domain-Name", "")


@pytest.mark.parametrize("name", ["outbound", "inbound", "contacts", "ip neighbours"])
def test_each_edge_type_has_its_own_limit(name):
    # A plain LIMIT let one large edge type crowd out the others.
    assert _all_queries()[name].endswith("LIMIT 50 PER TYPE(r)")


def test_gated_edges_are_not_mixed_with_free_ones():
    # A plan without contact data gets no rows for the whole query.
    gated = ("HAS_EMAIL", "HAS_PHONE", "REGISTERED_BY")
    for name, query in _all_queries().items():
        if name != "contacts":
            assert not any(edge in query for edge in gated), name


@pytest.mark.parametrize(
    ("entity_type", "value", "expected"),
    [
        ("Domain-Name", " Example.COM. ", "example.com"),
        ("IPv6-Addr", "2001:0DB8:0:0:0:0:0:1", "2001:db8::1"),
        ("IPv6-Addr", "not-an-address", "not-an-address"),
        ("IPv4-Addr", "192.0.2.1", "192.0.2.1"),
        ("Autonomous-System", "AS64500", "AS64500"),
    ],
)
def test_graph_name_uses_the_graphs_spelling(entity_type, value, expected):
    assert queries.graph_name(entity_type, value) == expected


def test_supported_entity_types():
    assert queries.supported_entity_types() == {
        "IPv4-Addr",
        "IPv6-Addr",
        "Domain-Name",
        "Autonomous-System",
    }


@pytest.mark.parametrize(
    ("value", "name"),
    [
        ("München.de", "xn--mnchen-3ya.de"),
        ("faß.example", "xn--fa-hia.example"),
        ("xn--mnchen-3ya.de", "xn--mnchen-3ya.de"),
        ("_dmarc.example.com", "_dmarc.example.com"),
        ("bad\u2024\u2024name", "bad\u2024\u2024name"),
    ],
)
def test_graph_name_encodes_unicode_domains(value, name):
    assert queries.graph_name("Domain-Name", value) == name
