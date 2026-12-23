"""Cypher queries the connector runs against the Whisper graph.

Values are inlined as JSON-escaped string literals, because ``/api/query``
takes no bound parameters.

Every query follows the same rules:

- It starts at one named node, so it stays fast on hub nodes.
- It returns named columns, never whole nodes. Node ids differ between graph
  servers and releases, so nothing here depends on them.
- ``LIMIT n PER TYPE(r)`` caps each edge type on its own. A plain ``LIMIT``
  let one large edge type crowd out all the others.
- It stays within two hops, the depth limit of a request without a plan.
- Contact data has its own query. A plan without contact data gets an empty
  answer for the *whole* query, not only for the contact columns.
"""

import ipaddress
import json

import idna

# Neighbours kept per edge type for facts about the seed itself.
FACT_LIMIT = 50

# Neighbours kept for "pivot" relationships, which can run to millions
# (a popular mail server serves millions of domains).
PIVOT_CAP = 25

# Web links kept per direction.
LINKS_TO_CAP = 25

# Announcing networks kept per IP. More than one is normal for anycast.
NETWORK_LIMIT = 10

# Rows read from DNS history, and registered lookalikes listed in the Note.
HISTORY_LIMIT = 200
VARIANT_CAP = 50

SUPPORTED_ENTITY_TYPES: frozenset[str] = frozenset(
    {"IPv4-Addr", "IPv6-Addr", "Domain-Name", "Autonomous-System"}
)

_GRAPH_LABEL: dict[str, str] = {
    "IPv4-Addr": "IPV4",
    "IPv6-Addr": "IPV6",
    "Domain-Name": "HOSTNAME",
    "Autonomous-System": "ASN",
}

# Boolean threat properties of a seed, in the order the Note prints them.
THREAT_FLAG_FIELDS: tuple[str, ...] = (
    "isC2",
    "isMalware",
    "isBotnet",
    "isPhishing",
    "isScam",
    "isSpam",
    "isBruteforce",
    "isScanner",
    "isDga",
    "isStateActor",
    "isExfilDestination",
    "isOfacSanctioned",
    "isAnonymizer",
    "isTor",
    "isProxy",
    "isVpn",
)

VERDICT_FIELDS: tuple[str, ...] = (
    "verdictLevel",
    "verdictScore",
    "verdictCoverage",
    "threatFirstSeen",
    "threatLastSeen",
)

_SEED_THREAT_FIELDS: tuple[str, ...] = (
    *VERDICT_FIELDS,
    "verdictBlocking",
    "verdictAdvisory",
    *THREAT_FLAG_FIELDS,
)

_DOMAIN_PROFILE_FIELDS: tuple[str, ...] = (
    "companyName",
    "registrationDate",
    "expirationDate",
    "domainStatus",
    "hasSpf",
    "spfAll",
    "hasDmarc",
    "dmarcPolicy",
    "hasDkim",
    "hasMtaSts",
    "popularityRank",
    "webInLinks",
    "webOutLinks",
)

_AS_PROFILE_FIELDS: tuple[str, ...] = (
    "orgName",
    "rir",
    "registrationDate",
    "networkInfoType",
    "networkScope",
    "asRank",
    "routedPrefixes",
    "announcedIpv4",
    "listedIps",
    "densityRatio",
    "memberMaxThreatLevel",
)


def _columns(alias: str, fields: tuple[str, ...]) -> str:
    return ", ".join(f"{alias}.{field} AS {field}" for field in fields)


# Columns describing one neighbour ``m`` reached over edge ``r``.
_NEIGHBOUR = (
    "type(r) AS rel, labels(m)[0] AS label, m.name AS name, "
    "m.displayName AS displayName, m.orgName AS orgName, "
    + _columns("m", VERDICT_FIELDS)
)

_CONTEXT_COLUMNS = "feeds, actors, techniques, truncated, coverage"

SEED_COLUMNS: tuple[str, ...] = (*_CONTEXT_COLUMNS.split(", "), "name")
NEIGHBOUR_COLUMNS: tuple[str, ...] = (
    "rel",
    "label",
    "name",
    "displayName",
    "orgName",
    *VERDICT_FIELDS,
)


def supported_entity_types() -> set[str]:
    """Return the OpenCTI entity types this connector can enrich."""
    return set(SUPPORTED_ENTITY_TYPES)


def graph_name(entity_type: str, value: str) -> str:
    """Return ``value`` the way the graph spells it.

    The graph stores hostnames in lowercase and in their encoded form
    (``xn--mnchen-3ya.de``), and IPv6 addresses compressed. OpenCTI keeps
    whatever spelling the observable was created with.
    """
    name = value.strip()
    if entity_type == "Domain-Name":
        name = name.lower().rstrip(".")
        if name.isascii():
            return name
        try:
            return idna.encode(name, uts46=True).decode("ascii")
        except idna.IDNAError:
            # Not a domain name: the lookup will simply find nothing.
            return name
    if entity_type == "IPv6-Addr":
        try:
            return ipaddress.ip_address(name).compressed
        except ValueError:
            # Not an address: the lookup will simply find nothing.
            return name
    return name


def _literal(value: str) -> str:
    if not value:
        raise ValueError("value is required")
    return json.dumps(str(value))


def _anchor(entity_type: str, value: str) -> str:
    return f"(n:{_GRAPH_LABEL[entity_type]} {{name: {_literal(value)}}})"


def seed_query(entity_type: str, value: str) -> str:
    """The seed's threat context and its own properties, in one request.

    ``whisper.context`` does not accept an AS number, so that seed is a plain
    property lookup.
    """
    if entity_type == "Autonomous-System":
        return (
            f"MATCH {_anchor(entity_type, value)} "
            f"RETURN n.name AS name, {_columns('n', _AS_PROFILE_FIELDS)}"
        )
    fields = _SEED_THREAT_FIELDS
    if entity_type == "Domain-Name":
        fields += _DOMAIN_PROFILE_FIELDS
    return (
        f"CALL whisper.context({_literal(value)}) "
        f"YIELD {_CONTEXT_COLUMNS} "
        f"OPTIONAL MATCH {_anchor(entity_type, value)} "
        f"RETURN {_CONTEXT_COLUMNS}, "
        f"n.name AS name, {_columns('n', fields)}"
    )


def _neighbours(anchor: str, pattern: str, limit: int) -> str:
    return f"MATCH {anchor}{pattern} RETURN {_NEIGHBOUR} LIMIT {limit} PER TYPE(r)"


# --- Domain-Name ------------------------------------------------------------

_SPF_EDGES = "SPF_INCLUDE|SPF_IP|SPF_A|SPF_MX|SPF_REDIRECT|SPF_EXISTS"


def domain_outbound_query(value: str) -> str:
    """Records the domain points at, and the domains it serves."""
    return _neighbours(
        _anchor("Domain-Name", value),
        "-[r:RESOLVES_TO|ALIAS_OF|HAS_REGISTRAR|PREV_REGISTRAR|"
        f"NAMESERVER_FOR|MAIL_FOR|{_SPF_EDGES}]->(m)",
        FACT_LIMIT,
    )


def domain_inbound_query(value: str) -> str:
    """The domain's own NS and MX hosts, its subdomains and inbound CNAMEs."""
    return _neighbours(
        _anchor("Domain-Name", value),
        "<-[r:NAMESERVER_FOR|MAIL_FOR|CHILD_OF|ALIAS_OF]-(m:HOSTNAME)",
        FACT_LIMIT,
    )


def domain_contacts_query(value: str) -> str:
    """WHOIS contacts and the registrant. Needs contact data in the plan."""
    return _neighbours(
        _anchor("Domain-Name", value),
        "-[r:HAS_EMAIL|HAS_PHONE|REGISTERED_BY]->(m)",
        FACT_LIMIT,
    )


def domain_links_query(value: str, *, inbound: bool) -> str:
    """A sample of the web pages linking to, or linked from, the domain."""
    arrow = "<-[r:LINKS_TO]-" if inbound else "-[r:LINKS_TO]->"
    return (
        f"MATCH {_anchor('Domain-Name', value)}{arrow}(m:HOSTNAME) "
        f"RETURN {_NEIGHBOUR} LIMIT {LINKS_TO_CAP}"
    )


def pivot_count_query(value: str, edge_type: str, *, inbound: bool) -> str:
    """How many neighbours a capped pivot really has."""
    arrow = f"<-[:{edge_type}]-" if inbound else f"-[:{edge_type}]->"
    return (
        f"MATCH {_anchor('Domain-Name', value)}{arrow}(m:HOSTNAME) "
        "RETURN count(m) AS total"
    )


def variants_query(value: str) -> str:
    """Registered lookalikes of the domain, most similar first."""
    return (
        f"CALL whisper.variants({_literal(value)}, null, true, true) "
        "YIELD variant, method, confidence "
        "RETURN variant, method, confidence "
        f"ORDER BY confidence DESC, variant LIMIT {VARIANT_CAP + 1}"
    )


def dns_history_query(entity_type: str, value: str) -> str:
    """Dated DNS records. The API does not charge this to the quota."""
    if entity_type == "Domain-Name":
        procedure, column = "whisper.history.dns", "value"
    else:
        procedure, column = "whisper.history.dnsReverse", "name"
    columns = (
        f"rrtype, {column}, current, firstObserved, lastObserved, "
        "endedNoLaterThan, available, error"
    )
    return (
        f"CALL {procedure}({_literal(value)}, {{limit: {HISTORY_LIMIT}}}) "
        f"YIELD {columns} RETURN rrtype, {column} AS value, current, "
        "firstObserved, lastObserved, endedNoLaterThan, available, error"
    )


# --- IP addresses -----------------------------------------------------------


def ip_neighbours_query(entity_type: str, value: str) -> str:
    """Names resolving to the address, SPF records naming it, its location."""
    return _neighbours(
        _anchor(entity_type, value),
        "-[r:RESOLVES_TO|SPF_IP|LOCATED_IN|HAS_COUNTRY]-(m)",
        FACT_LIMIT,
    )


def ip_reverse_dns_query(entity_type: str, value: str) -> str:
    """PTR names. The graph refuses HAS_PTR mixed with other edge types."""
    return _neighbours(
        _anchor(entity_type, value), "-[r:HAS_PTR]->(m:HOSTNAME)", FACT_LIMIT
    )


def ip_network_query(entity_type: str, value: str) -> str:
    """The announced prefixes covering the address and the ASNs behind them."""
    return (
        f"MATCH {_anchor(entity_type, value)}-[:ANNOUNCED_BY]->"
        "(ap:ANNOUNCED_PREFIX)<-[:ROUTES]-(asn:ASN) "
        "RETURN ap.name AS prefix, asn.name AS asn, asn.orgName AS orgName, "
        "ap.threatScore AS threatScore, ap.threatLevel AS threatLevel, "
        "ap.isAnycast AS isAnycast, ap.isMoas AS isMoas, "
        "ap.isWithdrawn AS isWithdrawn, ap.rpkiStatus AS rpkiStatus "
        f"LIMIT {NETWORK_LIMIT}"
    )


def ip_static_prefix_query(entity_type: str, value: str) -> str:
    """The registered (not announced) prefixes covering the address."""
    return (
        f"MATCH {_anchor(entity_type, value)}-[:BELONGS_TO]->(p) "
        f"RETURN p.name AS prefix LIMIT {NETWORK_LIMIT}"
    )


# --- Autonomous systems -----------------------------------------------------


def asn_neighbours_query(value: str) -> str:
    """Country, BGP neighbours and the operator's other networks."""
    return _neighbours(
        _anchor("Autonomous-System", value),
        "-[r:HAS_COUNTRY|BGP_NEIGHBOR|SHARES_OPERATOR_WITH]-(m)",
        FACT_LIMIT,
    )
