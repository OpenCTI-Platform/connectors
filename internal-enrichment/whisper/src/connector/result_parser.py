"""Translate rows of the Whisper graph into nodes the STIX mapper accepts.

A neighbour row carries ``label`` and ``name`` plus a few properties (see
``queries.NEIGHBOUR_COLUMNS``). ``translate_neighbour`` turns it into
``{"id", "type", "properties", "verdict"}``. The ``id`` is built from the
STIX type and the value, so the same entity reached by two queries is one
node. Graph node ids are not used: they change between servers and releases.

Labels without a STIX equivalent (PREFIX, FEED_SOURCE, PHONE, TLD, ...) have
no node; the connector reports the useful ones in Notes.
"""

import ipaddress
import logging
import re

from connector.iana_registrars import resolve_registrar_name
from connector.queries import VERDICT_FIELDS

logger = logging.getLogger(__name__)

# Graph label → node type consumed by ``converter_to_stix``.
_LABEL_TO_STIX_TYPE: dict[str, str] = {
    "IPV4": "ipv4-addr",
    "IPV6": "ipv6-addr",
    "HOSTNAME": "domain-name",
    "ASN": "autonomous-system",
    "EMAIL": "email-addr",
    "COUNTRY": "location",
    "CITY": "location",
    "ORGANIZATION": "identity",
    "REGISTRAR": "identity",
}

_ASN_NAME_RE = re.compile(r"^AS(\d+)$", re.IGNORECASE)

# "San Francisco (South Beach), US" → city, optional district, country code.
_CITY_RE = re.compile(r"^(?P<city>.+?)(?:\s+\([^()]*\))?,\s*(?P<cc>[A-Za-z]{2})$")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def is_valid_domain_name(value: str) -> bool:
    """RFC 1035 / 1123 check, matching what OpenCTI accepts as a Domain-Name.

    DNS names with underscores (``_dmarc.example.com``) are real records but
    OpenCTI rejects them as observables, so they must not reach the bundle.
    """
    if not value or len(value) > 253 or value.endswith("."):
        return False
    for label in value.split("."):
        if not (1 <= len(label) <= 63):
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all((c.isascii() and c.isalnum()) or c == "-" for c in label):
            return False
    return True


def parse_asn(name: object) -> int | None:
    """``"AS15169"`` → ``15169``, ``None`` for anything else."""
    match = _ASN_NAME_RE.match(str(name))
    return int(match.group(1)) if match else None


def invalid_hostname(row: dict) -> str | None:
    """The row's hostname when OpenCTI would reject it, else ``None``."""
    name = row.get("name")
    if row.get("label") != "HOSTNAME" or not isinstance(name, str) or not name:
        return None
    return None if is_ip(name) or is_valid_domain_name(name) else name


def make_node(stix_type: str, key: object, properties: dict, row: dict) -> dict:
    """Build one node, keyed by its type and value."""
    return {
        "id": f"{stix_type}:{key}",
        "type": stix_type,
        "properties": properties,
        "verdict": {field: row.get(field) for field in VERDICT_FIELDS},
    }


def translate_neighbour(row: dict) -> dict | None:
    """Turn one neighbour row into a node, or ``None`` if it has no mapping."""
    if not isinstance(row, dict):
        return None
    label, name = row.get("label"), row.get("name")
    if not isinstance(name, str) or not name:
        return None

    # The graph holds a few IP addresses under the HOSTNAME label.
    if label == "HOSTNAME" and is_ip(name):
        label = "IPV6" if ":" in name else "IPV4"

    stix_type = _LABEL_TO_STIX_TYPE.get(label)
    if stix_type is None:
        return None
    if stix_type == "domain-name" and not is_valid_domain_name(name):
        return None
    if stix_type == "autonomous-system":
        return _asn_node(name, row)
    if stix_type == "location":
        return _location_node(label, name, row)
    if stix_type == "identity":
        return _identity_node(label, name, row)
    return make_node(stix_type, name, {"value": name}, row)


def _asn_node(name: str, row: dict) -> dict | None:
    number = parse_asn(name)
    if number is None:
        logger.warning("dropping ASN with an unexpected name: %r", name)
        return None
    properties = {"number": number}
    if row.get("orgName"):
        properties["name"] = str(row["orgName"])
    return make_node("autonomous-system", number, properties, row)


def _location_node(label: str, name: str, row: dict) -> dict | None:
    if label == "COUNTRY":
        code = name.upper()
        return make_node("location", code, {"country": code}, row)
    # A CITY's ``name`` is a GeoNames key; the readable form is ``displayName``.
    match = _CITY_RE.match(str(row.get("displayName") or ""))
    if match is None:
        logger.warning("dropping CITY without a readable name: %r", name)
        return None
    city, code = match["city"], match["cc"].upper()
    # The district is left out: it varies per address, and would split one
    # city into many OpenCTI locations.
    full_name = f"{city}, {code}"
    properties = {"city": city, "country": code, "name": full_name}
    return make_node("location", full_name, properties, row)


def _identity_node(label: str, name: str, row: dict) -> dict | None:
    # Registrars are stored as ``iana:<id>`` or ``registrar:<raw name>``.
    cleaned = resolve_registrar_name(name) if label == "REGISTRAR" else name
    if not cleaned:
        return None
    properties = {"name": cleaned, "identity_class": "organization"}
    return make_node("identity", cleaned, properties, row)
