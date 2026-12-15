"""Helpers shared by the indicator's object creators and link functions.

Dates: every object built from the indicator, and every relationship, takes
the record's dates (``record_dates``): ``modified`` is ``last_updated``
(indicator/builder.py:438) and ``created`` is ``published_date``
(builder.py:450), or ``last_updated`` when the record has no publication date
or a later one.

Supported types: the connector discards the whole indicator when its ``type``
has no observable (builder.py:151-158, importer.py:749): every creator then
builds nothing (``observable_kind`` is ``None``).

The link functions find the objects they link in the bundle by STIX type and
properties: they re-derive the values the creators set from the native
values, through the helpers below that both sides call.
"""

import ipaddress
import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from stix2 import Bundle
from stix2.v21 import Relationship
from stix2.v21.base import _STIXBase21

from crowdstrike_indicator.models import CrowdStrikeIndicator

# CrowdStrike indicator type -> kind of observable (builder.py:91-125). Types
# absent here have no observable nor pattern: the connector skips them, and so
# does the transform for the types STIX 2.1 does not define (user_agent,
# bitcoin_address, coin_address: STIX gaps, see transform-report.yml).
OBSERVABLE_KINDS = {
    "domain": "domain-name",
    "email_address": "email-addr",
    "email_subject": "email-subject",
    "file_name": "file-name",
    "file_path": "file-name",
    "hash_md5": "MD5",
    "hash_sha1": "SHA-1",
    "hash_sha256": "SHA-256",
    "ip_address": "ip-address",
    "ip_address_block": "ip-address-block",
    "mutex_name": "mutex",
    "url": "url",
}

HASH_KINDS = ("MD5", "SHA-1", "SHA-256")


def observable_kind(indicator: CrowdStrikeIndicator) -> str | None:
    """Kind of observable of the indicator's ``type``, ``None`` when unsupported."""
    return OBSERVABLE_KINDS.get(indicator.type or "")


def observable_path(indicator: CrowdStrikeIndicator) -> tuple[str, list[str]]:
    """STIX type of the indicator's observable and the path of its value
    (utils/indicators.py), e.g. ``("file", ["hashes", "SHA-256"])``.

    An IP address (or block) is ``ipv6-addr`` or ``ipv4-addr`` by its version;
    a value that is no IP raises ``ValueError``, as in the connector.
    """
    kind = observable_kind(indicator)
    if kind is None:
        raise ValueError(f"Unsupported indicator type: {indicator.type}")
    if kind in ("ip-address", "ip-address-block"):
        parse = ipaddress.ip_address if kind == "ip-address" else ipaddress.ip_network
        version = parse(indicator.indicator).version
        return ("ipv6-addr" if version == 6 else "ipv4-addr"), ["value"]
    if kind in HASH_KINDS:
        return "file", ["hashes", kind]
    if kind == "file-name":
        return "file", ["name"]
    if kind == "mutex":
        return "mutex", ["name"]
    if kind == "email-subject":
        return "email-message", ["subject"]
    return kind, ["value"]


def record_dates(indicator: CrowdStrikeIndicator) -> dict[str, datetime]:
    """``created`` and ``modified`` of every object built from the indicator."""
    modified = indicator.last_updated
    published = indicator.published_date
    created = modified if published is None else min(published, modified)
    return {"created": created, "modified": modified}


# --- labels (crowdstrike_feeds_services/utils/labels.py)

_CAMEL_SPLIT = re.compile(r"(?<=[a-z])(?=[A-Z])")
_MITRE_PREFIXES = ("mitre attck/", "mitre att&ck/", "mitre attack/")
_PROMOTED_PREFIXES = (*_MITRE_PREFIXES, "malware/", "actor/", "threat type/", "threat-type/")


def _normalize_label(value: str) -> str:
    """``DataObfuscation`` -> ``Data Obfuscation``, whitespace collapsed (labels.py:36)."""
    value = value.strip()
    if " " not in value and _CAMEL_SPLIT.search(value):
        value = _CAMEL_SPLIT.sub(" ", value)
    return " ".join(value.split())


def _dedupe(values: Iterable[str], case_sensitive: bool = False) -> list[str]:
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        key = value if case_sensitive else value.lower()
        if key not in seen:
            seen.add(key)
            unique.append(value)
    return unique


def label_names(indicator: CrowdStrikeIndicator) -> list[str]:
    """Normalized label names, once each (labels.py:56 extract_label_names)."""
    names = (_normalize_label(label.name or "") for label in indicator.labels)
    return _dedupe((name for name in names if name), case_sensitive=True)


def _promoted(indicator: CrowdStrikeIndicator, *prefixes: str) -> list[str]:
    """Values after ``<prefix>`` of the labels starting with one of the prefixes."""
    values = []
    for name in label_names(indicator):
        if name.lower().startswith(prefixes):
            value = name.split("/", 1)[1].strip()
            if value:
                values.append(value)
    return _dedupe(values)


def malware_families(indicator: CrowdStrikeIndicator) -> list[str]:
    """Family names of the ``Malware/<family>`` labels, once each, case aside
    (labels.py:165). The malware creator names its objects so, and the link
    function finds them by these names."""
    return _promoted(indicator, "malware/")


_ATTACK_PREFIXES = ("mitre attck/", "mitre att&ck/", "mitre attack/")
_TECHNIQUE_ID = re.compile(r"^(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)


def attack_pattern_values(indicator: CrowdStrikeIndicator) -> list[str]:
    """The technique of each ``Mitre ATTCK/<tactic>/<technique>`` label, once each, case
    aside (labels.py:140-185): the last segment, reduced to its id (``T1059.001``) when
    it starts with one, else the segment itself."""
    values = []
    for name in label_names(indicator):
        prefix = next((p for p in _ATTACK_PREFIXES if name.lower().startswith(p)), None)
        if prefix is None:
            continue
        parts = [part.strip() for part in name[len(prefix) :].strip("/").split("/")]
        technique = next((part for part in reversed(parts) if part), "")
        if not technique:
            continue
        found = _TECHNIQUE_ID.match(technique)
        values.append(found.group(1).upper() if found else technique)
    return _dedupe(values)


def label_threat_types(indicator: CrowdStrikeIndicator) -> list[str]:
    """Values of the ``Threat Type/<type>`` labels (labels.py:177)."""
    return _promoted(indicator, "threat type/", "threat-type/")


def indicator_labels(indicator: CrowdStrikeIndicator) -> list[str]:
    """Labels of the indicator and its observable (builder.py:337).

    The label names left once the promoted ones (ATT&CK, malware, actor, threat
    type) are removed (labels.py:197); when none is left, every label name, as
    the connector falls back to them.
    """
    names = label_names(indicator)
    kept = [name for name in names if not name.lower().startswith(_PROMOTED_PREFIXES)]
    return kept or names


def indicator_types(indicator: CrowdStrikeIndicator) -> list[str]:
    """API threat types (else those of the labels), domain types and IP address
    types, stripped, once each case aside (importer.py:643-666)."""
    threat_types = indicator.threat_types or label_threat_types(indicator)
    merged = [*threat_types, *indicator.domain_types, *indicator.ip_address_types]
    values = (str(value).strip() for value in merged)
    return _dedupe(value for value in values if value)


# --- other native values


def actor_names(indicator: CrowdStrikeIndicator) -> list[str]:
    """Names of the resolved actors, once each: the intrusion sets' names."""
    return list(dict.fromkeys(actor.name for actor in indicator.resolved_actors if actor.name))


def vulnerability_names(indicator: CrowdStrikeIndicator) -> list[str]:
    """Vulnerability names (CVE ids), stripped, once each (builder.py:282)."""
    return list(dict.fromkeys(name.strip() for name in indicator.vulnerabilities if name.strip()))


def sector_names(indicator: CrowdStrikeIndicator) -> list[str]:
    """Targeted sector names, stripped, once each (builder.py:256)."""
    return list(dict.fromkeys(name.strip() for name in indicator.targets if name.strip()))


def vocabulary_value(vocabulary: Iterable[str], candidate: str) -> str | None:
    """The candidate, lowercased and hyphenated, when it is in the vocabulary."""
    value = re.sub(r"[^a-z0-9]+", "-", candidate.lower()).strip("-")
    return value if value in set(vocabulary) else None


# --- bundle


def objects_of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    """The objects of ``bundle`` of a STIX type (an empty bundle has no ``objects``)."""
    return [obj for obj in bundle.get("objects", []) if obj["type"] == stix_type]


def indicator_of(bundle: Bundle) -> Any | None:
    """The indicator of the element, when the bundle holds it."""
    found = objects_of_type(bundle, "indicator")
    return found[0] if found else None


def relationship(
    relationship_type: str,
    source: _STIXBase21,
    target: _STIXBase21,
    indicator: CrowdStrikeIndicator,
) -> Relationship:
    """A relationship dated like the record; the connector sets no
    ``start_time`` nor ``stop_time`` on the indicator's relationships."""
    return Relationship(
        relationship_type=relationship_type,
        source_ref=source["id"],
        target_ref=target["id"],
        **record_dates(indicator),
    )
