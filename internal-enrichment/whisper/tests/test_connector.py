"""End-to-end tests of the enrichment callback against a fake graph."""

import json

import pytest
import stix2
from conftest import _v7_payload, neighbour
from connector.connector import WhisperConnector
from connector.exceptions import (
    StixMappingError,
    WhisperAuthError,
    WhisperEntitlementError,
    WhisperQuotaError,
    WhisperTransportError,
)
from connector.whisper_client import Quota
from pycti import Label

DOMAIN = "example.test"
IP = "192.0.2.10"
EVIDENCED = "malicious-evidenced"


def _enrich(connector, entity_type="Domain-Name", value=DOMAIN, **extra):
    observable = {
        "id": "observable--x",
        "entity_type": entity_type,
        "observable_value": value,
        **extra,
    }
    return connector._process_message(_v7_payload(observable))


def _objects(helper):
    helper.send_stix2_bundle.assert_called_once()
    return json.loads(helper.send_stix2_bundle.call_args[0][0])["objects"]


def _relationships(objects):
    """``{(type, description, source value, target value)}``."""
    label = {
        o["id"]: o.get("value") or o.get("name") or o.get("country") for o in objects
    }
    return {
        (
            o["relationship_type"],
            o.get("description"),
            label[o["source_ref"]],
            label[o["target_ref"]],
        )
        for o in objects
        if o["type"] == "relationship"
    }


def _note(objects, abstract):
    found = [
        o["content"]
        for o in objects
        if o["type"] == "note" and o["abstract"] == abstract
    ]
    return found[0] if found else None


def _seed_row(**properties):
    return {"feeds": [], "actors": [], "techniques": [], "truncated": [], **properties}


# --- Callback guards --------------------------------------------------------


def test_missing_enrichment_entity_returns_status(connector, helper):
    assert "missing enrichment_entity" in connector._process_message({})
    helper.send_stix2_bundle.assert_not_called()


def test_observable_without_value(connector, helper, client):
    assert "no value to enrich" in _enrich(connector, "IPv4-Addr", None)
    client.execute_cypher.assert_not_called()


def test_as_without_number(connector, client):
    status = _enrich(connector, "Autonomous-System", "Some Network")
    assert "no AS number to enrich" in status
    client.execute_cypher.assert_not_called()


def test_no_data_sends_nothing(connector, helper):
    assert _enrich(connector) == f"No Whisper data for {DOMAIN}"
    helper.send_stix2_bundle.assert_not_called()


def test_value_field_is_accepted(connector, graph):
    observable = {"id": "x", "entity_type": "Domain-Name", "value": "Example.TEST"}
    connector._process_message(_v7_payload(observable))
    assert '"example.test"' in graph.queries["seed"]


# --- Domain-Name ------------------------------------------------------------


def test_domain_relationships_keep_their_descriptions(connector, helper, graph):
    graph["outbound"] = [
        neighbour("RESOLVES_TO", "IPV4", "192.0.2.1"),
        neighbour("RESOLVES_TO", "IPV6", "2001:db8::1"),
        neighbour("ALIAS_OF", "HOSTNAME", "cdn.example"),
        neighbour("HAS_REGISTRAR", "REGISTRAR", "iana:292"),
        neighbour("NAMESERVER_FOR", "HOSTNAME", "served.example"),
        neighbour("MAIL_FOR", "HOSTNAME", "mailed.example"),
    ]
    graph["inbound"] = [
        neighbour("NAMESERVER_FOR", "HOSTNAME", "ns1.example"),
        neighbour("MAIL_FOR", "HOSTNAME", "mx1.example"),
        neighbour("CHILD_OF", "HOSTNAME", "www.example.test"),
        neighbour("ALIAS_OF", "HOSTNAME", "alias.example"),
    ]
    graph["contacts"] = [
        neighbour("REGISTERED_BY", "ORGANIZATION", "Example Inc"),
        neighbour("HAS_EMAIL", "EMAIL", "admin@example.test"),
    ]
    graph["links_out"] = [neighbour("LINKS_TO", "HOSTNAME", "out.example")]
    graph["links_in"] = [neighbour("LINKS_TO", "HOSTNAME", "in.example")]
    _enrich(connector)
    assert _relationships(_objects(helper)) == {
        ("resolves-to", "a-record", DOMAIN, "192.0.2.1"),
        ("resolves-to", "aaaa-record", DOMAIN, "2001:db8::1"),
        ("related-to", "cname", DOMAIN, "cdn.example"),
        ("related-to", "registrar", DOMAIN, "MarkMonitor Inc."),
        ("related-to", "nameserver-for-domain", DOMAIN, "served.example"),
        ("related-to", "mail-server-for-domain", DOMAIN, "mailed.example"),
        ("related-to", "name-server", DOMAIN, "ns1.example"),
        ("related-to", "mx-server", DOMAIN, "mx1.example"),
        ("related-to", "subdomain", DOMAIN, "www.example.test"),
        ("related-to", "cname-pointing-to-seed", DOMAIN, "alias.example"),
        ("related-to", "registered-by", DOMAIN, "Example Inc"),
        ("related-to", "whois-email", DOMAIN, "admin@example.test"),
        ("related-to", "links-to-outbound", DOMAIN, "out.example"),
        ("related-to", "links-to-inbound", "in.example", DOMAIN),
    }


def test_domain_uses_ten_charged_lookups(connector, graph):
    _enrich(connector)
    charged = [lookup for lookup in graph.asked if lookup != "history"]
    assert len(charged) == 10
    assert len(set(charged)) == len(charged)


def test_current_registrar_wins_over_previous(connector, helper, graph):
    # The graph names a past registrar by raw text and the current by IANA id.
    graph["outbound"] = [
        neighbour("PREV_REGISTRAR", "REGISTRAR", "registrar:MarkMonitor Inc."),
        neighbour("HAS_REGISTRAR", "REGISTRAR", "iana:292"),
    ]
    _enrich(connector)
    objects = _objects(helper)
    assert _relationships(objects) == {
        ("related-to", "registrar", DOMAIN, "MarkMonitor Inc.")
    }
    ids = [o["id"] for o in objects]
    assert len(ids) == len(set(ids))


def test_pivots_are_capped_and_the_total_is_reported(connector, helper, graph):
    graph["inbound"] = [
        neighbour("CHILD_OF", "HOSTNAME", f"h{n}.example.test") for n in range(50)
    ] + [neighbour("ALIAS_OF", "HOSTNAME", f"a{n}.example") for n in range(30)]
    graph["count"] = [{"total": 37841}]
    _enrich(connector)
    objects = _objects(helper)
    subdomains = [r for r in _relationships(objects) if r[1] == "subdomain"]
    assert len(subdomains) == 25
    content = _note(objects, "Whisper results not shown")
    assert "37,841 subdomains; showing 25" in content
    # 30 rows came back below the lookup's own cap, so no count is needed.
    assert "30 domains with a CNAME to it; showing 25" in content
    assert graph.asked.count("count") == 1


def test_pivot_total_unknown_when_the_count_fails(connector, helper, graph):
    graph["inbound"] = [
        neighbour("CHILD_OF", "HOSTNAME", f"h{n}.example.test") for n in range(50)
    ]
    graph["count"] = WhisperTransportError("timeout")
    status = _enrich(connector)
    content = _note(_objects(helper), "Whisper results not shown")
    assert "at least 50 subdomains; showing 25" in content
    assert "failed: count of subdomains" in status


def test_web_links_use_the_stored_counts(connector, helper, graph):
    graph["seed"] = [_seed_row(webOutLinks=0, webInLinks=919229)]
    graph["links_in"] = [neighbour("LINKS_TO", "HOSTNAME", "in.example")]
    _enrich(connector)
    assert "links_out" not in graph.asked
    content = _note(_objects(helper), "Whisper results not shown")
    assert "919,229 domains linking to it" in content


def test_domain_notes(connector, helper, graph):
    graph["seed"] = [_seed_row(companyName="Example Inc")]
    graph["outbound"] = [neighbour("SPF_INCLUDE", "HOSTNAME", "_spf.example.com")]
    graph["contacts"] = [neighbour("HAS_PHONE", "PHONE", "+15550100")]
    graph["variants"] = [{"variant": "examp1e.test"}]
    graph["history"] = [{"rrtype": "A", "value": "192.0.2.9", "current": False}]
    graph["inbound"] = [neighbour("CHILD_OF", "HOSTNAME", "_dmarc.example.test")]
    _enrich(connector)
    objects = _objects(helper)
    assert "Example Inc" in _note(objects, "Whisper domain profile")
    assert "_spf.example.com" in _note(objects, "Whisper SPF policy")
    assert "+15550100" in _note(objects, "Whisper WHOIS phone contacts")
    assert "examp1e.test" in _note(objects, "Whisper domain variants")
    assert "192.0.2.9" in _note(objects, "Whisper past DNS records")
    dropped = _note(objects, "Whisper dropped non-RFC-1035 DNS records")
    assert "_dmarc.example.test (CHILD_OF)" in dropped
    # An SPF include is policy, not a name we failed to import.
    assert "_spf.example.com" not in dropped


def test_domain_that_is_its_own_nameserver_ships_no_self_loop(connector, helper, graph):
    graph["inbound"] = [
        neighbour("NAMESERVER_FOR", "HOSTNAME", DOMAIN),
        neighbour("NAMESERVER_FOR", "HOSTNAME", "ns2.example"),
    ]
    _enrich(connector)
    assert _relationships(_objects(helper)) == {
        ("related-to", "name-server", DOMAIN, "ns2.example")
    }


def test_reenrichment_updates_the_same_objects(connector, helper, graph):
    graph["seed"] = [_seed_row(popularityRank=10)]
    graph["outbound"] = [neighbour("RESOLVES_TO", "IPV4", "192.0.2.1")]
    _enrich(connector)
    first = {o["id"] for o in _objects(helper)}
    helper.send_stix2_bundle.reset_mock()
    # A number that moved must update the Note, not add a second one.
    graph["seed"] = [_seed_row(popularityRank=11)]
    _enrich(connector)
    assert {o["id"] for o in _objects(helper)} == first


# --- IP addresses -----------------------------------------------------------


def test_ip_relationships(connector, helper, graph):
    graph["location"] = [
        neighbour("RESOLVES_TO", "HOSTNAME", "host.example"),
        neighbour("SPF_IP", "HOSTNAME", "sender.example"),
        neighbour("LOCATED_IN", "CITY", "geoname:1", displayName="Berlin (Mitte), DE"),
        neighbour("HAS_COUNTRY", "COUNTRY", "DE"),
    ]
    graph["ptr"] = [neighbour("HAS_PTR", "HOSTNAME", "ptr.example")]
    graph["network"] = [
        {"prefix": "192.0.2.0/24", "asn": "AS64500", "orgName": "Example Net"}
    ]
    _enrich(connector, "IPv4-Addr", IP)
    assert _relationships(_objects(helper)) == {
        ("resolves-to", "RESOLVES_TO", "host.example", IP),
        ("related-to", "SPF_IP", IP, "sender.example"),
        ("related-to", "LOCATED_IN", IP, "Berlin, DE"),
        ("related-to", "HAS_COUNTRY", IP, "DE"),
        ("related-to", "HAS_PTR", IP, "ptr.example"),
        ("related-to", "ANNOUNCED_BY", IP, "Example Net"),
    }


def test_network_name_missing_still_ships_the_as(connector, helper, graph):
    # Issue #103: a missing name must not cost the AS or its relationship.
    graph["network"] = [{"prefix": "192.0.2.0/24", "asn": "AS64500", "orgName": None}]
    _enrich(connector, "IPv4-Addr", IP)
    objects = _objects(helper)
    [asn] = [o for o in objects if o["type"] == "autonomous-system"]
    assert asn["number"] == 64500 and "name" not in asn
    assert "Announced by: AS64500" in _note(objects, "Whisper network context")


def test_static_prefix_failure_keeps_the_announcing_network(connector, helper, graph):
    # Issue #103: the registered prefix fails on its own.
    graph["network"] = [{"prefix": "192.0.2.0/24", "asn": "AS64500"}]
    graph["static"] = WhisperTransportError("HTTP 503")
    status = _enrich(connector, "IPv4-Addr", IP)
    objects = _objects(helper)
    assert [o for o in objects if o["type"] == "autonomous-system"]
    content = _note(objects, "Whisper network context")
    assert "AS64500" in content and "Registered prefix" not in content
    assert "failed: registered prefix" in status


def test_malformed_network_rows_are_skipped(connector, helper, graph):
    # Issue #103: a malformed row used to abort the whole enrichment.
    graph["network"] = ["junk", {"asn": None}, {"asn": "AS64500", "prefix": None}]
    graph["static"] = [{"prefix": ["192.0.0.0/16"]}, {"prefix": "192.0.0.0/8"}]
    _enrich(connector, "IPv4-Addr", IP)
    content = _note(_objects(helper), "Whisper network context")
    assert "AS64500" in content
    assert "Registered prefix: 192.0.0.0/8" in content


def test_several_announcers_become_several_as(connector, helper, graph):
    graph["network"] = [
        {"prefix": "192.0.2.0/24", "asn": "AS64500", "isMoas": True},
        {"prefix": "192.0.2.0/24", "asn": "AS64501", "isMoas": True},
        {"prefix": "192.0.0.0/16", "asn": "AS64500"},
    ]
    _enrich(connector, "IPv4-Addr", IP)
    objects = _objects(helper)
    numbers = [o["number"] for o in objects if o["type"] == "autonomous-system"]
    assert numbers == [64500, 64501]


# --- Autonomous systems -----------------------------------------------------


def test_as_enrichment(connector, helper, graph):
    graph["asn_seed"] = [{"name": "AS64500", "orgName": "Example Net", "asRank": 7}]
    graph["asn_neighbours"] = [
        neighbour("BGP_NEIGHBOR", "ASN", "AS64501", orgName="Peer Net"),
        neighbour("HAS_COUNTRY", "COUNTRY", "NL"),
    ]
    _enrich(connector, "Autonomous-System", "Example Net", number=64500)
    objects = _objects(helper)
    assert _relationships(objects) == {
        ("related-to", "BGP_NEIGHBOR", "Example Net", "Peer Net"),
        ("related-to", "HAS_COUNTRY", "Example Net", "NL"),
    }
    assert "CAIDA AS rank: 7" in _note(objects, "Whisper network profile")
    assert '"AS64500"' in graph.queries["asn_seed"]
    assert "identify" not in graph.asked


# --- Threat verdicts → Indicators (issue #32) --------------------------------


def _indicators(objects):
    return [o for o in objects if o["type"] == "indicator"]


def test_flagged_seed_becomes_an_indicator(connector, helper, graph):
    graph["seed"] = [
        _seed_row(
            verdictLevel="CRITICAL",
            verdictScore=60.0,
            verdictCoverage="malicious-evidenced",
            threatFirstSeen=1772634519000,
            threatLastSeen=1787755487594,
        )
    ]
    _enrich(connector, "IPv4-Addr", IP)
    objects = _objects(helper)
    [indicator] = _indicators(objects)
    assert indicator["pattern"] == f"[ipv4-addr:value = '{IP}']"
    # OpenCTI sets the confidence itself, from the connector user.
    assert "confidence" not in indicator
    assert indicator["x_opencti_score"] == 90
    assert indicator["labels"] == ["whisper:critical"]
    # OpenCTI counts the expiry from valid_from, so it is the last listing.
    assert indicator["valid_from"].startswith("2026-08-26")
    assert "First listed on 2026-03-04" in indicator["description"]
    # An import only adds labels, so the levels it no longer has are removed.
    [operation] = indicator["opencti_upsert_operations"]
    assert operation["operation"] == "remove"
    assert Label.generate_id("whisper:high") in operation["value"]
    assert Label.generate_id("whisper:critical") not in operation["value"]
    [seed] = [o for o in objects if o["type"] == "ipv4-addr"]
    links = [
        (o["source_ref"], o["target_ref"])
        for o in objects
        if o.get("relationship_type") == "based-on"
    ]
    assert links == [(indicator["id"], seed["id"])]


def test_flagged_neighbour_becomes_an_indicator(connector, helper, graph):
    graph["outbound"] = [
        neighbour(
            "RESOLVES_TO",
            "IPV4",
            "192.0.2.1",
            verdictLevel="HIGH",
            verdictCoverage=EVIDENCED,
        ),
        neighbour(
            "RESOLVES_TO",
            "IPV4",
            "192.0.2.2",
            verdictLevel="LOW",
            verdictCoverage=EVIDENCED,
        ),
    ]
    _enrich(connector)
    [indicator] = _indicators(_objects(helper))
    assert indicator["name"] == "192.0.2.1"


@pytest.mark.parametrize(
    ("level", "coverage"),
    [
        ("LOW", "malicious-evidenced"),
        ("NONE", "listing-stopped"),
        ("UNKNOWN", "no-data"),
        (None, None),
        # Public resolvers sit on many lists; the allowlist overrides them.
        ("HIGH", "known-clean"),
        # Evidence that points both ways is for a person to decide.
        ("HIGH", "ambiguous"),
    ],
)
def test_weak_or_allowlisted_verdicts_create_no_indicator(
    connector, helper, graph, level, coverage
):
    graph["seed"] = [_seed_row(verdictLevel=level, verdictCoverage=coverage)]
    graph["ptr"] = [neighbour("HAS_PTR", "HOSTNAME", "ptr.example")]
    _enrich(connector, "IPv4-Addr", IP)
    assert _indicators(_objects(helper)) == []


@pytest.mark.parametrize(("setting", "count"), [("OFF", 0), ("HIGH", 1), ("LOW", 2)])
def test_indicator_level_is_configurable(
    helper, client, graph, make_config, setting, count
):
    config = make_config(indicator_min_level=setting)
    connector = WhisperConnector(helper=helper, config=config, client=client)
    graph["outbound"] = [
        neighbour(
            "RESOLVES_TO",
            "IPV4",
            "192.0.2.1",
            verdictLevel="HIGH",
            verdictCoverage=EVIDENCED,
        ),
        neighbour(
            "RESOLVES_TO",
            "IPV4",
            "192.0.2.2",
            verdictLevel="LOW",
            verdictCoverage=EVIDENCED,
        ),
    ]
    _enrich(connector)
    assert len(_indicators(_objects(helper))) == count


def test_threat_actor_is_linked_without_an_author(connector, helper, graph):
    graph["seed"] = [_seed_row(actors=[{"id": "G0016", "name": "APT29"}])]
    _enrich(connector)
    objects = _objects(helper)
    [actor] = [o for o in objects if o["type"] == "intrusion-set"]
    # The actor belongs to the MITRE connector; Whisper only adds the link.
    assert "created_by_ref" not in actor
    assert ("related-to", "threat-actor-attribution", DOMAIN, "APT29") in (
        _relationships(objects)
    )


# --- Quota, entitlement and failures (issue #115) ----------------------------


def test_low_quota_finishes_and_logs_what_it_skipped(connector, helper, graph):
    graph.quota = Quota(hourly_remaining=2)
    graph["outbound"] = [neighbour("RESOLVES_TO", "IPV4", "192.0.2.1")]
    status = _enrich(connector)
    assert [a for a in graph.asked if a != "history"] == ["seed", "outbound"]
    assert _objects(helper)
    assert "skipped to stay within quota" in status
    assert "lookalike domains" in status
    message, meta = helper.connector_logger.warning.call_args[0]
    assert message == "Whisper lookups skipped"
    assert "lookalike domains" in meta["lookups"]


def test_spent_quota_stops_with_a_clear_message(connector, helper, graph):
    graph.quota = Quota(hourly_remaining=0, hourly_reset_at="2026-12-22T23:00:00Z")
    with pytest.raises(WhisperQuotaError, match="hourly.*resets at 2026-12-22T23"):
        _enrich(connector)
    assert graph.asked == []
    helper.send_stix2_bundle.assert_not_called()


def test_missing_contact_entitlement_keeps_the_rest(connector, helper, graph):
    graph["outbound"] = [neighbour("RESOLVES_TO", "IPV4", "192.0.2.1")]
    graph["contacts"] = WhisperEntitlementError("not entitled to contact data")
    status = _enrich(connector)
    assert "not in the key's plan: WHOIS contacts" in status
    assert "variants" in graph.asked
    assert _objects(helper)


def test_rejected_key_fails_the_enrichment(connector, helper, graph):
    graph.quota = WhisperAuthError("rejected the API key")
    with pytest.raises(WhisperAuthError):
        _enrich(connector)
    helper.send_stix2_bundle.assert_not_called()


def test_outage_is_an_error_not_an_empty_result(connector, helper, graph):
    for lookup in ("seed", "outbound", "inbound"):
        graph[lookup] = WhisperTransportError("HTTP 503")
    with pytest.raises(WhisperTransportError):
        _enrich(connector)
    helper.send_stix2_bundle.assert_not_called()


# --- TLP ceiling ------------------------------------------------------------


def test_tlp_check_refuses_when_marking_exceeds_max_tlp(helper, client, make_config):
    # WhisperSettings is frozen, so we can't mutate the default fixture's
    # max_tlp — build a fresh instance via the make_config factory with
    # the lowered TLP ceiling, then feed it a TLP:RED observable. The
    # connector must refuse to enrich, log a warning, and NOT call Whisper.
    config = make_config(connector_overrides={"max_tlp": "TLP:AMBER"})
    connector = WhisperConnector(helper=helper, config=config, client=client)
    observable = {
        "id": "ipv4--x",
        "entity_type": "IPv4-Addr",
        "observable_value": "8.8.8.8",
        "objectMarking": [{"definition_type": "TLP", "definition": "TLP:RED"}],
    }
    result = connector._process_message(_v7_payload(observable))
    assert "exceeds connector.max_tlp" in result
    helper.send_stix2_bundle.assert_not_called()
    helper.connector_logger.warning.assert_called()


def test_tlp_check_refuses_when_any_marking_exceeds_max_tlp(
    helper, client, make_config
):
    # Every TLP of the entity is checked, not only the last one.
    config = make_config(connector_overrides={"max_tlp": "TLP:AMBER"})
    connector = WhisperConnector(helper=helper, config=config, client=client)
    observable = {
        "id": "ipv4--x",
        "entity_type": "IPv4-Addr",
        "observable_value": "8.8.8.8",
        "objectMarking": [
            {"definition_type": "TLP", "definition": "TLP:RED"},
            {"definition_type": "TLP", "definition": "TLP:GREEN"},
        ],
    }
    result = connector._process_message(_v7_payload(observable))
    assert "exceeds connector.max_tlp=amber" in result
    client.execute_cypher.assert_not_called()


def test_tlp_check_allows_marking_at_or_below_max_tlp(connector, client):
    # An AMBER observable under a TLP:RED ceiling must proceed to the
    # normal enrichment flow (cypher fired, bundle sent / not sent based
    # on whether Whisper has data).
    observable = {
        "id": "ipv4--x",
        "entity_type": "IPv4-Addr",
        "observable_value": "8.8.8.8",
        "objectMarking": [{"definition_type": "TLP", "definition": "TLP:AMBER"}],
    }
    result = connector._process_message(_v7_payload(observable))
    assert "No Whisper data" in result  # ran the query, got nothing
    client.execute_cypher.assert_called()


def test_tlp_check_ignores_non_tlp_markings(connector, client):
    # Other marking definition types (e.g. statements, PAP) shouldn't
    # trigger the TLP-ceiling check — only `definition_type == "TLP"`.
    observable = {
        "id": "ipv4--x",
        "entity_type": "IPv4-Addr",
        "observable_value": "8.8.8.8",
        "objectMarking": [
            {"definition_type": "statement", "definition": "Some statement"},
        ],
    }
    result = connector._process_message(_v7_payload(observable))
    # Got through the TLP gate to the enrichment path.
    assert "No Whisper data" in result
    client.execute_cypher.assert_called()


# --- v7 callback shape: playbook pass-through (issue #65) -----------------


def test_unsupported_entity_with_event_type_returns_not_supported(
    connector, helper, client
):
    # Real-time event for an out-of-scope entity: return the clear
    # "not supported" status; do NOT ship a bundle, do NOT call Whisper.
    observable = {
        "id": "url--x",
        "entity_type": "Url",
        "value": "https://example.test/",
    }
    result = connector._process_message(_v7_payload(observable, event_type="create"))
    assert "not supported" in result
    client.execute_cypher.assert_not_called()
    helper.send_stix2_bundle.assert_not_called()


def test_unsupported_entity_in_playbook_chain_passes_bundle_through(
    connector, helper, client
):
    # No event_type means the worker handed this to us via a playbook
    # chain. The v7 playbook_compatible=True contract: out-of-scope
    # entities still get their original stix_objects bundle shipped
    # downstream, unchanged. Critical so playbook chains don't lose
    # data when they pass through this connector.
    observable = {
        "id": "url--x",
        "entity_type": "Url",
        "value": "https://example.test/",
    }
    playbook_objects = [
        {
            "type": "url",
            "id": "url--00000000-0000-0000-0000-000000000001",
            "value": "https://example.test/",
        },
        {
            "type": "marking-definition",
            "id": "marking-definition--00000000-0000-0000-0000-000000000002",
        },
    ]
    result = connector._process_message(
        _v7_payload(observable, event_type=None, stix_objects=playbook_objects)
    )
    assert "playbook pass-through" in result
    client.execute_cypher.assert_not_called()
    helper.stix2_create_bundle.assert_called_once_with(playbook_objects)
    helper.send_stix2_bundle.assert_called_once()


def test_playbook_chain_with_no_stix_objects_returns_status_no_send(
    connector, helper, client
):
    # Defensive: playbook chain delivered an out-of-scope entity with no
    # supporting stix_objects. We have nothing to forward, so don't call
    # send_stix2_bundle — just return a status string.
    observable = {
        "id": "url--x",
        "entity_type": "Url",
        "value": "https://example.test/",
    }
    result = connector._process_message(
        _v7_payload(observable, event_type=None, stix_objects=[])
    )
    assert "playbook pass-through" in result
    assert "no stix_objects" in result
    helper.send_stix2_bundle.assert_not_called()


REPORT = {
    "type": "report",
    "id": "report--1",
    "name": "Incident",
    "object_refs": ["domain-name--1"],
}


PLAYBOOK_SEED = {
    "type": "domain-name",
    "id": stix2.DomainName(value=DOMAIN).id,
    "value": DOMAIN,
    "x_opencti_score": 80,
    "object_marking_refs": ["marking-definition--1"],
}


def _playbook(connector, entity_type="Domain-Name", value=DOMAIN, **extra):
    """Run one playbook step whose bundle holds the seed and a report."""
    seed = dict(PLAYBOOK_SEED)
    observable = {
        "id": "x",
        "entity_type": entity_type,
        "observable_value": value,
        **extra,
    }
    payload = _v7_payload(observable, event_type=None, stix_objects=[REPORT, seed])
    return seed, connector._process_message(payload)


def test_playbook_keeps_the_objects_it_received(connector, helper, graph):
    graph["outbound"] = [neighbour("RESOLVES_TO", "IPV4", "192.0.2.1")]
    seed, _ = _playbook(connector)
    objects = _objects(helper)
    assert REPORT in objects
    [sent_seed] = [o for o in objects if o["id"] == seed["id"]]
    assert sent_seed.items() >= seed.items()
    assert "192.0.2.1" in {o.get("value") for o in objects}


@pytest.mark.parametrize(
    ("observable", "status"),
    [
        ({}, "No Whisper data"),
        ({"value": None}, "no value to enrich"),
        (
            {"objectMarking": [{"definition_type": "TLP", "definition": "TLP:RED"}]},
            "exceeds connector.max_tlp",
        ),
    ],
)
def test_playbook_goes_on_when_whisper_adds_nothing(
    helper, client, make_config, observable, status
):
    connector = WhisperConnector(
        helper=helper,
        config=make_config(connector_overrides={"max_tlp": "TLP:AMBER"}),
        client=client,
    )
    seed, returned = _playbook(connector, **observable)
    assert status in returned
    assert _objects(helper) == [REPORT, seed]


def _spend_quota(graph):
    graph.quota = Quota(hourly_remaining=0, hourly_reset_at="2026-12-22T23:00:00Z")


def _reject_key(graph):
    graph.quota = WhisperAuthError("rejected the API key")


def _break_graph(graph):
    for lookup in ("seed", "outbound", "inbound"):
        graph[lookup] = WhisperTransportError("HTTP 503")


@pytest.mark.parametrize(
    ("failure", "error"),
    [
        (_spend_quota, WhisperQuotaError),
        (_reject_key, WhisperAuthError),
        (_break_graph, WhisperTransportError),
    ],
)
def test_playbook_goes_on_when_whisper_fails(connector, helper, graph, failure, error):
    # The work still ends in error, but the next step gets its bundle once.
    failure(graph)
    with pytest.raises(error):
        _playbook(connector)
    assert _objects(helper) == [REPORT, PLAYBOOK_SEED]


def test_playbook_goes_on_when_the_answer_cannot_be_mapped(
    connector, helper, graph, monkeypatch
):
    graph["outbound"] = [neighbour("RESOLVES_TO", "IPV4", "192.0.2.1")]

    def unmappable(*_args, **_kwargs):
        raise StixMappingError("no STIX type")

    monkeypatch.setattr("connector.connector.build_bundle", unmappable)
    with pytest.raises(StixMappingError):
        _playbook(connector)
    assert _objects(helper) == [REPORT, PLAYBOOK_SEED]


def test_playbook_bundle_that_failed_to_send_is_not_sent_again(
    connector, helper, graph
):
    graph["outbound"] = [neighbour("RESOLVES_TO", "IPV4", "192.0.2.1")]
    helper.send_stix2_bundle.side_effect = RuntimeError("queue closed")
    with pytest.raises(RuntimeError):
        _playbook(connector)
    helper.send_stix2_bundle.assert_called_once()


def test_full_lookups_are_reported_for_addresses(connector, helper, graph):
    graph["location"] = [
        neighbour("RESOLVES_TO", "HOSTNAME", f"h{i}.example") for i in range(50)
    ]
    _enrich(connector, "IPv4-Addr", IP)
    content = _note(_objects(helper), "Whisper results not shown")
    assert "at least 50 hostnames that resolve to it; showing 50" in content


def test_full_dns_history_is_reported_even_when_all_is_current(
    connector, helper, graph
):
    graph["history"] = [
        {"rrtype": "A", "value": f"192.0.2.{i}", "current": True} for i in range(200)
    ]
    _enrich(connector)
    content = _note(_objects(helper), "Whisper results not shown")
    assert "more DNS history than the 200 records read" in content


def test_odd_rows_do_not_lose_the_enrichment(connector, helper, graph):
    graph["seed"] = [
        _seed_row(
            verdictLevel="HIGH",
            verdictCoverage=EVIDENCED,
            threatFirstSeen=10**20,
            threatLastSeen=10**20,
            actors=[{"name": 7}, {"name": None}],
        )
    ]
    graph["contacts"] = [{"rel": "HAS_PHONE", "label": "PHONE"}]
    graph["history"] = [
        {"rrtype": "A", "value": "192.0.2.1", "current": False, "lastObserved": "2026"},
        {"rrtype": "A", "value": "192.0.2.2", "current": False, "lastObserved": 5},
    ]
    assert _enrich(connector).startswith("Enriched")
    assert any(o["type"] == "indicator" for o in _objects(helper))
