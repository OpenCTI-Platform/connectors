"""Collect what the Whisper graph knows about one observable.

``enrich`` runs the lookups for the seed's type and returns an
``Enrichment``: nodes, relationships and STIX objects ready for the bundle.
Lookups run in order of importance, so a key that is short on quota loses the
least useful ones first (see ``lookups.LookupRun``).
"""

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from connector import notes, queries
from connector.catalog import get_canonical_enrichment_queries
from connector.converter_to_stix import (
    build_attribution,
    build_indicator,
    build_note,
    is_flagged,
    map_node,
)
from connector.lookups import LookupRun
from connector.result_parser import (
    invalid_hostname,
    make_node,
    parse_asn,
    translate_neighbour,
)

_SEED_STIX_TYPE: dict[str, str] = {
    "IPv4-Addr": "ipv4-addr",
    "IPv6-Addr": "ipv6-addr",
    "Domain-Name": "domain-name",
    "Autonomous-System": "autonomous-system",
}

# Graph edge → relationship description, per direction. Order matters: a pair
# of entities keeps the first ``related-to`` it gets, so a current registrar
# must come before a previous one, and facts come before pivots.
_OUTBOUND_FACTS: dict[str, str] = {
    "RESOLVES_TO": "a-record",
    "ALIAS_OF": "cname",
    "HAS_REGISTRAR": "registrar",
    "PREV_REGISTRAR": "previous-registrar",
}
_INBOUND_FACTS: dict[str, str] = {
    "NAMESERVER_FOR": "name-server",
    "MAIL_FOR": "mx-server",
}
_CONTACT_FACTS: dict[str, str] = {
    "REGISTERED_BY": "registered-by",
    "HAS_EMAIL": "whois-email",
}


@dataclass(frozen=True)
class _Pivot:
    edge_type: str
    description: str
    phrase: str


_OUTBOUND_PIVOTS: tuple[_Pivot, ...] = (
    _Pivot("NAMESERVER_FOR", "nameserver-for-domain", "domains it is a nameserver for"),
    _Pivot("MAIL_FOR", "mail-server-for-domain", "domains it is a mail server for"),
)
_INBOUND_PIVOTS: tuple[_Pivot, ...] = (
    _Pivot("CHILD_OF", "subdomain", "subdomains"),
    _Pivot("ALIAS_OF", "cname-pointing-to-seed", "domains with a CNAME to it"),
)


# What an IP or AS lookup calls an edge type that came back full.
_FULL_TYPES: dict[str, str] = {
    "RESOLVES_TO": "hostnames that resolve to it",
    "SPF_IP": "domains whose SPF record names it",
    "HAS_PTR": "reverse DNS names",
    "BGP_NEIGHBOR": "BGP neighbours",
    "SHARES_OPERATOR_WITH": "networks of the same operator",
}


@dataclass
class Enrichment:
    """Everything one run collected about ``seed``."""

    seed: dict
    seed_label: str
    seed_stix_id: str = field(init=False)
    nodes: dict[str, dict] = field(default_factory=dict)
    edges: list[dict] = field(default_factory=list)
    extra_objects: list[Any] = field(default_factory=list)
    _edge_keys: set[tuple[str, str, str]] = field(default_factory=set)
    _invalid_names: dict[str, str] = field(default_factory=dict)
    _overflow: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.seed_stix_id = map_node(self.seed).id

    @property
    def is_empty(self) -> bool:
        return not self.edges and not self.extra_objects

    def link(
        self,
        node: dict,
        description: str,
        rel_type: str = "related-to",
        *,
        from_neighbour: bool = False,
    ) -> None:
        """Relate the seed and ``node``. The first description for a pair wins."""
        if node["id"] == self.seed["id"]:
            return
        self.nodes.setdefault(self.seed["id"], self.seed)
        self.nodes.setdefault(node["id"], node)
        source, target = self.seed["id"], node["id"]
        if from_neighbour:
            source, target = target, source
        key = (source, target, rel_type)
        if key in self._edge_keys:
            return
        self._edge_keys.add(key)
        properties = {"description": description}
        self.edges.append(
            {
                "source_id": source,
                "target_id": target,
                "type": rel_type,
                "properties": properties,
            }
        )

    def link_row(self, row: dict, description: str, **kwargs: Any) -> None:
        """Relate the seed to a neighbour row, noting names STIX cannot hold."""
        name = invalid_hostname(row)
        if name:
            self._invalid_names.setdefault(name, str(row.get("rel") or description))
            return
        node = translate_neighbour(row)
        if node is not None:
            self.link(node, description, **kwargs)

    def note(self, abstract: str, content: str) -> None:
        """Attach a Note to the seed. Empty content attaches nothing."""
        if content:
            # The seed's name keeps two seeds with the same facts from sharing
            # one Note: OpenCTI merges Notes whose text is identical.
            body = f"{self.seed_label}\n\n{content}"
            self.extra_objects.append(build_note(self.seed_stix_id, body, abstract))

    def overflow(
        self, total: int, phrase: str, shown: int, *, at_least: bool = False
    ) -> None:
        count = f"at least {total:,}" if at_least else f"{total:,}"
        self._overflow.append(f"Whisper found {count} {phrase}; showing {shown}.")

    def full_types(self, rows: list[dict], phrases: dict[str, str]) -> None:
        """Name each edge type whose lookup came back full."""
        found = Counter(row.get("rel") for row in rows)
        for edge_type, phrase in phrases.items():
            if found[edge_type] >= queries.FACT_LIMIT:
                shown = found[edge_type]
                self.overflow(shown, phrase, shown, at_least=True)

    def past_dns(self, rows: list[dict]) -> None:
        self.note("Whisper past DNS records", notes.past_dns(rows))
        if len(rows) >= queries.HISTORY_LIMIT:
            self._overflow.append(
                f"Whisper holds more DNS history than the {len(rows)} records read."
            )

    def close(self, indicator_min_level: str) -> None:
        """Add what depends on the complete result."""
        self.note("Whisper results not shown", "\n".join(self._overflow))
        self.note(
            "Whisper dropped non-RFC-1035 DNS records",
            notes.invalid_hostnames(self._invalid_names),
        )
        for node in {self.seed["id"]: self.seed, **self.nodes}.values():
            if is_flagged(node, indicator_min_level):
                self.nodes.setdefault(node["id"], node)
                self.extra_objects.extend(build_indicator(node))


def enrich(
    run: LookupRun, entity_type: str, value: str, indicator_min_level: str
) -> Enrichment:
    """Run every lookup for the seed and return what came back."""
    name = queries.graph_name(entity_type, value)
    seed_rows = run.rows("threat context", queries.seed_query(entity_type, name))
    row = seed_rows[0] if seed_rows else {}
    result = Enrichment(seed=_seed_node(entity_type, value, row), seed_label=value)

    if entity_type == "Autonomous-System":
        _enrich_asn(run, result, name, row)
    else:
        _add_threat_context(result, row)
        if entity_type == "Domain-Name":
            _enrich_domain(run, result, name, row)
        else:
            _enrich_ip(run, result, entity_type, name)
    result.close(indicator_min_level)
    return result


def _seed_node(entity_type: str, value: str, row: dict) -> dict:
    # The seed keeps OpenCTI's own spelling, so its STIX id matches the
    # observable the analyst enriched.
    stix_type = _SEED_STIX_TYPE[entity_type]
    if stix_type != "autonomous-system":
        return make_node(stix_type, value, {"value": value}, row)
    number = parse_asn(value)
    properties = {"number": number}
    if row.get("orgName"):
        properties["name"] = str(row["orgName"])
    return make_node(stix_type, number, properties, row)


def _add_threat_context(result: Enrichment, row: dict) -> None:
    result.note("Whisper threat intelligence", notes.threat_evidence(row))
    actors = [a for a in row.get("actors") or [] if isinstance(a, dict)]
    result.extra_objects.extend(build_attribution(result.seed_stix_id, actors))


def _add_catalog_assessment(
    run: LookupRun, result: Enrichment, entity_type: str, name: str
) -> None:
    procedures = get_canonical_enrichment_queries(entity_type, name)
    results = {proc: run.rows(proc, query) for proc, query in procedures.items()}
    result.note(
        "Whisper graph catalog assessment",
        notes.catalog_assessment(results, list(procedures)),
    )


# --- Domain-Name ------------------------------------------------------------


def _enrich_domain(run: LookupRun, result: Enrichment, name: str, seed: dict) -> None:
    result.note("Whisper domain profile", notes.domain_profile(seed))

    outbound = run.rows("DNS records", queries.domain_outbound_query(name))
    inbound = run.rows(
        "nameservers, mail hosts and subdomains", queries.domain_inbound_query(name)
    )
    result.full_types(outbound, {"RESOLVES_TO": "addresses it resolves to"})
    _link_facts(result, outbound, _OUTBOUND_FACTS)
    _link_facts(result, inbound, _INBOUND_FACTS)
    spf = [row for row in outbound if str(row.get("rel")).startswith("SPF_")]
    result.note("Whisper SPF policy", notes.spf_policy(spf))

    contacts = run.rows(
        "WHOIS contacts", queries.domain_contacts_query(name), contact_data=True
    )
    _link_facts(result, contacts, _CONTACT_FACTS)
    phones = [
        str(r["name"])
        for r in contacts
        if r.get("rel") == "HAS_PHONE" and r.get("name")
    ]
    result.note("Whisper WHOIS phone contacts", notes.phone_contacts(phones))

    _add_catalog_assessment(run, result, "Domain-Name", name)
    _link_pivots(run, result, name, outbound, _OUTBOUND_PIVOTS, inbound=False)
    _link_pivots(run, result, name, inbound, _INBOUND_PIVOTS, inbound=True)
    _link_web(run, result, name, seed)

    result.past_dns(
        run.rows(
            "DNS history", queries.dns_history_query("Domain-Name", name), charged=False
        )
    )
    variants = run.rows("lookalike domains", queries.variants_query(name))
    result.note("Whisper domain variants", notes.lookalikes(variants))


def _link_facts(result: Enrichment, rows: list[dict], facts: dict[str, str]) -> None:
    for edge_type, description in facts.items():
        for row in rows:
            if row.get("rel") != edge_type:
                continue
            if edge_type == "RESOLVES_TO":
                ipv6 = row.get("label") == "IPV6"
                record = "aaaa-record" if ipv6 else description
                result.link_row(row, record, rel_type="resolves-to")
            else:
                result.link_row(row, description)


def _link_pivots(
    run: LookupRun,
    result: Enrichment,
    name: str,
    rows: list[dict],
    pivots: tuple[_Pivot, ...],
    *,
    inbound: bool,
) -> None:
    for pivot in pivots:
        found = [row for row in rows if row.get("rel") == pivot.edge_type]
        for row in found[: queries.PIVOT_CAP]:
            result.link_row(row, pivot.description)
        if len(found) <= queries.PIVOT_CAP:
            continue
        total, at_least = len(found), False
        if len(found) >= queries.FACT_LIMIT:
            # The lookup itself hit its cap, so only a count knows the total.
            counted = run.rows(
                f"count of {pivot.phrase}",
                queries.pivot_count_query(name, pivot.edge_type, inbound=inbound),
            )
            count = counted[0].get("total") if counted else None
            if isinstance(count, int):
                total = count
            else:
                at_least = True
        result.overflow(total, pivot.phrase, queries.PIVOT_CAP, at_least=at_least)


def _link_web(run: LookupRun, result: Enrichment, name: str, seed: dict) -> None:
    for inbound, direction, count_field, phrase in (
        (False, "outbound", "webOutLinks", "domains it links to"),
        (True, "inbound", "webInLinks", "domains linking to it"),
    ):
        total = seed.get(count_field)
        if total == 0:
            continue
        rows = run.rows(
            f"{direction} web links", queries.domain_links_query(name, inbound=inbound)
        )
        for row in rows:
            result.link_row(row, f"links-to-{direction}", from_neighbour=inbound)
        if isinstance(total, int) and total > queries.LINKS_TO_CAP:
            result.overflow(total, phrase, len(rows))


# --- IP addresses -----------------------------------------------------------


def _enrich_ip(run: LookupRun, result: Enrichment, entity_type: str, name: str) -> None:
    neighbours = run.rows(
        "hostnames and location", queries.ip_neighbours_query(entity_type, name)
    )
    for row in neighbours:
        if row.get("rel") == "RESOLVES_TO":
            result.link_row(
                row, "RESOLVES_TO", rel_type="resolves-to", from_neighbour=True
            )
        else:
            result.link_row(row, str(row.get("rel")))
    result.full_types(neighbours, _FULL_TYPES)

    _add_network_context(run, result, entity_type, name)
    pointers = run.rows("reverse DNS", queries.ip_reverse_dns_query(entity_type, name))
    for row in pointers:
        result.link_row(row, "HAS_PTR")
    result.full_types(pointers, _FULL_TYPES)
    _add_catalog_assessment(run, result, entity_type, name)
    result.past_dns(
        run.rows(
            "DNS history", queries.dns_history_query(entity_type, name), charged=False
        )
    )


def _add_network_context(
    run: LookupRun, result: Enrichment, entity_type: str, name: str
) -> None:
    """Announcing networks and prefixes.

    The static prefix is a lookup of its own: when it fails, the announcing
    networks still ship (issue #103).
    """
    announcers: dict[int, dict] = {}
    rows = run.rows("announcing network", queries.ip_network_query(entity_type, name))
    for row in rows:
        number = parse_asn(row.get("asn"))
        if number is None or number in announcers:
            continue
        announcers[number] = {**row, "number": number}
        asn = translate_neighbour(
            {"label": "ASN", "name": row["asn"], "orgName": row.get("orgName")}
        )
        if asn is not None:
            result.link(asn, "ANNOUNCED_BY")

    static = run.rows(
        "registered prefix", queries.ip_static_prefix_query(entity_type, name)
    )
    prefixes = [r["prefix"] for r in static if isinstance(r.get("prefix"), str)]
    result.note(
        "Whisper network context",
        notes.network_context(list(announcers.values()), prefixes),
    )


# --- Autonomous systems -----------------------------------------------------


def _enrich_asn(run: LookupRun, result: Enrichment, name: str, seed: dict) -> None:
    result.note("Whisper network profile", notes.as_profile(seed))
    neighbours = run.rows("network neighbours", queries.asn_neighbours_query(name))
    for row in neighbours:
        result.link_row(row, str(row.get("rel")))
    result.full_types(neighbours, _FULL_TYPES)
    _add_catalog_assessment(run, result, "Autonomous-System", name)
