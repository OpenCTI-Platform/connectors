"""Helpers shared by the object creators and the link functions of a Rösti report.

Dates: ``modified`` is the report's ``last_updated``; ``created`` is the
publication date (``date``, midnight UTC), or ``modified`` when the report has
none or a later one. Every object built from the element, and every
relationship, takes them (``record_dates``). The connector sets no
``start_time`` nor ``stop_time``.

IOCs: the connector converts the IOCs of a report group by group (IOCs next to
each other sharing an ``entity_ref`` are combined, converter.py:520-697). That
conversion is done once here, as plain data (``indicator_units``): the
indicator creator and the observable creators build their objects from the
units, and the link functions re-derive the same units to find the objects they
link in the bundle (an indicator by ``pattern_type`` and ``pattern``, an
observable by its STIX type and its values, ``observable_key``).

The settings of the connector that filter IOCs (``ROSTI_IOC_TYPES``,
``ROSTI_IDS_ONLY``, ``ROSTI_MAX_RISK_LEVEL``) are not applied: the provider
builds every IOC.
"""

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time
from typing import Any

from stix2 import Bundle
from stix2.v21 import (
    URL,
    DomainName,
    EmailAddress,
    ExternalReference,
    File,
    IPv4Address,
    IPv6Address,
    Mutex,
    Relationship,
)
from stix2.v21.base import _STIXBase21

from rosti_reports.models import RostiIOC, RostiReport

ROSTI_URL = "https://rosti.dev"
ROSTI_REPORT_URL = ROSTI_URL + "/reports/{id}"

# Score (0-100) per Rösti false-positive risk level (converter.py:76).
RISK_LEVEL_TO_SCORE = {0: 80, -1: 70, 1: 60, 2: 50, 3: 40, 4: 25, 5: 10}

# Rösti IOC tag -> STIX indicator type; other tags give "malicious-activity"
# (converter.py:79).
TAG_TO_INDICATOR_TYPE = {
    "proxy": "anonymization",
    "compromised": "compromised",
    "lookup": "benign",
    "tracker": "benign",
}

# Hash IOC types and STIX hash algorithm names (converter.py:87).
HASH_ALGORITHMS = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha512": "SHA-512",
    "ssdeep": "SSDEEP",
    "sha224": "SHA-224",  # indicator only: no File holds it
}
HASH_PATTERN_ORDER = ["MD5", "SHA-1", "SHA-224", "SHA-256", "SHA-512", "SSDEEP"]
HASH_NAME_PRIORITY = ["SHA-256", "SHA-512", "SHA-1", "MD5", "SHA-224", "SSDEEP"]
HASH_HEX_LENGTHS = {"MD5": 32, "SHA-1": 40, "SHA-224": 56, "SHA-256": 64, "SHA-512": 128}
SSDEEP_RE = re.compile(r"^\d+:[A-Za-z0-9/+]+:[A-Za-z0-9/+]+(,.*)?$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)(?:[^\s.](?:[^\s.]{0,61}[^\s.])?\.)+[^\s.]{2,63}$")
EMAIL_RE = re.compile(
    r"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$"
)

FILE_IOC_TYPES = {*HASH_ALGORITHMS, "filename", "filepath"}
NETWORK_IOC_TYPES = {"url", "domain", "domain:port", "domain:ip", "ip", "ip:port", "cidr"}
NETWORK_TYPE_ORDER = {"url": 0, "domain-name": 1, "ipv4-addr": 2, "ipv6-addr": 3}

OBSERVABLE_CLASSES: dict[str, Any] = {
    "ipv4-addr": IPv4Address,
    "ipv6-addr": IPv6Address,
    "domain-name": DomainName,
    "url": URL,
    "email-addr": EmailAddress,
    "mutex": Mutex,
    "file": File,
}

MITRE_SOURCE = "mitre-attack"


# --- dates


def as_utc(moment: datetime) -> datetime:
    """A datetime without time zone is taken as UTC."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def midnight(day: date) -> datetime:
    """A date as midnight UTC (converter.py:204)."""
    return datetime.combine(day, time.min, tzinfo=UTC)


def record_dates(report: RostiReport) -> dict[str, datetime]:
    """``created`` and ``modified`` of every object built from the report."""
    modified = as_utc(report.last_updated)
    created = modified if report.date is None else min(midnight(report.date), modified)
    return {"created": created, "modified": modified}


def published(report: RostiReport) -> datetime:
    """Publication date of the report; ``last_updated`` when it has none."""
    return as_utc(report.last_updated) if report.date is None else midnight(report.date)


# --- discrepancies carried as external references


def opencti_reference(field_name: str, value: object) -> ExternalReference:
    """An OpenCTI-only property carried as an external reference: the original
    field name as ``source_name``, the value as text as ``description``."""
    text = str(value).lower() if isinstance(value, bool) else str(value)
    return ExternalReference(source_name=field_name, description=text)


# --- IOC conversion into units


@dataclass
class ObservableSpec:
    """An observable to build: its STIX type and its identifying properties."""

    stix_type: str
    props: dict[str, Any]


@dataclass
class IndicatorUnit:
    """One indicator (of one IOC or a combined group, or a YARA rule) and what
    the connector builds around it."""

    name: str
    pattern: str
    pattern_type: str
    iocs: list[RostiIOC]
    notes: list[str] = field(default_factory=list)
    observables: list[ObservableSpec] = field(default_factory=list)
    resolves_to: list[tuple[ObservableSpec, ObservableSpec]] = field(default_factory=list)
    yara_tags: list[str] = field(default_factory=list)
    valid_from_day: date | None = None


@dataclass
class _Mapped:
    observables: list[ObservableSpec]
    comparison: str
    main_type: str
    notes: list[str] = field(default_factory=list)
    resolves_to: list[tuple[ObservableSpec, ObservableSpec]] = field(default_factory=list)


class _Skip(Exception):
    """An IOC value the connector skips (converter.py ConversionError)."""


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _split_host_port(value: str) -> tuple[str, str]:
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        return host, rest.lstrip(":")
    host, _, port = value.rpartition(":")
    return host, port


def _map_ip(value: str) -> _Mapped:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise _Skip(f"Invalid IP address or CIDR: {value}") from error
    stix_type = "ipv4-addr" if network.version == 4 else "ipv6-addr"
    return _Mapped(
        [ObservableSpec(stix_type, {"value": value})], f"{stix_type}:value = '{value}'", stix_type
    )


def _map_domain(value: str) -> _Mapped:
    if not DOMAIN_RE.match(value):
        raise _Skip(f"Invalid domain name: {value!r}")
    return _Mapped(
        [ObservableSpec("domain-name", {"value": value})],
        f"domain-name:value = '{_escape(value)}'",
        "domain-name",
    )


def _map_host_port(value: str, mapper: Callable[[str], _Mapped]) -> _Mapped:
    host, port = _split_host_port(value)
    if not host or not port.isdigit():
        raise _Skip(f"Expected host:port, got {value!r}")
    mapped = mapper(host)
    mapped.notes.append(f"Seen on port {port}.")
    return mapped


def _map_domain_ip(value: str) -> _Mapped:
    domain, _, ip_value = value.partition(":")
    if not domain or not ip_value:
        raise _Skip(f"Expected domain:ip, got {value!r}")
    mapped = _map_domain(domain)
    ip_spec = _map_ip(ip_value).observables[0]
    mapped.resolves_to.append((mapped.observables[0], ip_spec))
    mapped.observables.append(ip_spec)
    mapped.notes.append(f"Resolved to {ip_value}.")
    return mapped


def _check_hash(algorithm: str, value: str) -> None:
    if algorithm == "SSDEEP":
        if not SSDEEP_RE.match(value):
            raise _Skip(f"Not an ssdeep hash: {value!r}")
    elif not re.fullmatch(rf"[0-9a-fA-F]{{{HASH_HEX_LENGTHS[algorithm]}}}", value):
        raise _Skip(f"Invalid {algorithm} hash: {value!r}")


def _hash_comparison(algorithm: str, value: str) -> str:
    return f"file:hashes.'{algorithm}' = '{_escape(value)}'"


def _map_hash(algorithm: str, value: str) -> _Mapped:
    _check_hash(algorithm, value)
    comparison = _hash_comparison(algorithm, value)
    if algorithm == "SHA-224":
        # The connector builds no File for it: only the indicator.
        return _Mapped([], comparison, "file")
    return _Mapped([ObservableSpec("file", {"hashes": {algorithm: value}})], comparison, "file")


def _file_name(value: str, is_path: bool) -> tuple[str, str | None]:
    name = value.replace("\\", "/").rsplit("/", 1)[-1] if is_path else value
    if not name:
        raise _Skip(f"No file name in {value!r}")
    return name, (f"Full path: {value}" if name != value else None)


def _map_file(value: str, is_path: bool) -> _Mapped:
    name, note = _file_name(value, is_path)
    mapped = _Mapped(
        [ObservableSpec("file", {"name": name})], f"file:name = '{_escape(name)}'", "file"
    )
    if note:
        mapped.notes.append(note)
    return mapped


def _map_email(value: str) -> _Mapped:
    if not EMAIL_RE.match(value):
        raise _Skip(f"Invalid email address: {value!r}")
    return _Mapped(
        [ObservableSpec("email-addr", {"value": value})],
        f"email-addr:value = '{_escape(value)}'",
        "email-addr",
    )


def _map_simple(stix_type: str, prop: str) -> Callable[[str], _Mapped]:
    def mapper(value: str) -> _Mapped:
        return _Mapped(
            [ObservableSpec(stix_type, {prop: value})],
            f"{stix_type}:{prop} = '{_escape(value)}'",
            stix_type,
        )

    return mapper


def _map_custom(stix_type: str) -> Callable[[str], _Mapped]:
    """``user-agent`` and ``cryptocurrency-wallet``: STIX 2.1 defines no such
    observable, so none is built; the indicator keeps its pattern."""

    def mapper(value: str) -> _Mapped:
        return _Mapped([], f"{stix_type}:value = '{_escape(value)}'", stix_type)

    return mapper


def _hash_mapper(algorithm: str) -> Callable[[str], _Mapped]:
    return lambda value: _map_hash(algorithm, value)


def _mappers() -> dict[str, Callable[[str], _Mapped]]:
    mappers: dict[str, Callable[[str], _Mapped]] = {
        "ip": _map_ip,
        "cidr": _map_ip,
        "domain": _map_domain,
        "ip:port": lambda value: _map_host_port(value, _map_ip),
        "domain:port": lambda value: _map_host_port(value, _map_domain),
        "domain:ip": _map_domain_ip,
        "filename": lambda value: _map_file(value, False),
        "filepath": lambda value: _map_file(value, True),
        "url": _map_simple("url", "value"),
        "email": _map_email,
        "mutex": _map_simple("mutex", "name"),
        "user-agent": _map_custom("user-agent"),
        "blockchain": _map_custom("cryptocurrency-wallet"),
    }
    for ioc_type, algorithm in HASH_ALGORITHMS.items():
        mappers[ioc_type] = _hash_mapper(algorithm)
    return mappers


IOC_MAPPERS = _mappers()


def _map_ioc(ioc: RostiIOC) -> _Mapped:
    mapper = IOC_MAPPERS.get(ioc.type)
    if mapper is None:
        raise _Skip(f"Unsupported IOC type {ioc.type!r}")
    return mapper(ioc.value.strip())


def ioc_tags(iocs: Iterable[RostiIOC]) -> list[str]:
    """Tags of the IOCs, once each, sorted (converter.py:445)."""
    return sorted({tag for ioc in iocs for tag in ioc.tags or []})


def _unit(iocs: list[RostiIOC], pattern: str, name: str, notes: list[str]) -> IndicatorUnit:
    return IndicatorUnit(name=name, pattern=pattern, pattern_type="stix", iocs=iocs, notes=notes)


def _single(ioc: RostiIOC) -> IndicatorUnit:
    if ioc.type == "port":
        raise _Skip("IOC type 'port' is not imported")
    mapped = _map_ioc(ioc)
    unit = _unit([ioc], f"[{mapped.comparison}]", ioc.value.strip(), mapped.notes)
    unit.observables = mapped.observables
    unit.resolves_to = mapped.resolves_to
    return unit


def _single_units(iocs: Iterable[RostiIOC]) -> list[IndicatorUnit]:
    units = []
    for ioc in iocs:
        try:
            units.append(_single(ioc))
        except _Skip:
            continue
    return units


def _combine_files(iocs: list[RostiIOC]) -> list[IndicatorUnit]:
    hashes: dict[str, str] = {}
    names: list[str] = []
    notes: list[str] = []
    kept: list[RostiIOC] = []
    conflict = False
    for ioc in iocs:
        value = ioc.value.strip()
        try:
            if ioc.type in HASH_ALGORITHMS:
                algorithm = HASH_ALGORITHMS[ioc.type]
                _check_hash(algorithm, value)
                known = hashes.setdefault(algorithm, value)
                same = known == value if algorithm == "SSDEEP" else known.lower() == value.lower()
                conflict = conflict or not same
            else:
                name, note = _file_name(value, ioc.type == "filepath")
                if name not in names:
                    names.append(name)
                if note:
                    notes.append(note)
        except _Skip:
            continue
        kept.append(ioc)
    if conflict or len(kept) < 2:
        return _single_units(kept)
    if hashes:
        comparisons = [
            _hash_comparison(a, hashes[a]) for a in sorted(hashes, key=HASH_PATTERN_ORDER.index)
        ]
        name = hashes[min(hashes, key=HASH_NAME_PRIORITY.index)]
    else:
        comparisons = [f"file:name = '{_escape(n)}'" for n in sorted(names)]
        name = names[0]
    unit = _unit(kept, "[" + " OR ".join(comparisons) + "]", name, notes)
    props: dict[str, Any] = {}
    file_hashes = {a: v for a, v in hashes.items() if a != "SHA-224"}
    if file_hashes:
        props["hashes"] = file_hashes
    if names:
        props["name"] = names[0]  # the other names have no STIX property
    if props:
        unit.observables = [ObservableSpec("file", props)]
    return [unit]


def _combine_network(iocs: list[RostiIOC]) -> list[IndicatorUnit]:
    mapped_iocs: list[tuple[RostiIOC, _Mapped]] = []
    for ioc in iocs:
        try:
            mapped_iocs.append((ioc, _map_ioc(ioc)))
        except _Skip:
            continue
    if len(mapped_iocs) < 2:
        return _single_units(ioc for ioc, _ in mapped_iocs)

    observables: dict[Any, ObservableSpec] = {}
    resolves: dict[Any, tuple[ObservableSpec, ObservableSpec]] = {}
    comparisons: dict[str, tuple[str, str]] = {}
    notes: list[str] = []
    for ioc, mapped in mapped_iocs:
        for spec in mapped.observables:
            observables.setdefault(observable_key(spec.stix_type, spec.props), spec)
        for domain, address in mapped.resolves_to:
            resolves.setdefault(
                (observable_key(domain.stix_type, domain.props), observable_key(address.stix_type, address.props)),
                (domain, address),
            )
        comparisons.setdefault(mapped.comparison, (mapped.main_type, ioc.value.strip()))
        notes.extend(mapped.notes)

    domains = [s for s in observables.values() if s.stix_type == "domain-name"]
    addresses = [
        s
        for s in observables.values()
        if s.stix_type in ("ipv4-addr", "ipv6-addr") and "/" not in s.props["value"]
    ]
    if len(domains) == 1:  # with several domains, which resolves to which IP is unknown
        for address in addresses:
            resolves.setdefault(
                (observable_key(domains[0].stix_type, domains[0].props), observable_key(address.stix_type, address.props)),
                (domains[0], address),
            )

    ordered = sorted(
        comparisons.items(), key=lambda item: (NETWORK_TYPE_ORDER.get(item[1][0], 9), item[0])
    )
    pattern = " OR ".join(f"[{comparison}]" for comparison, _ in ordered)
    unit = _unit([ioc for ioc, _ in mapped_iocs], pattern, ordered[0][1][1], notes)
    unit.observables = list(observables.values())
    unit.resolves_to = list(resolves.values())
    return [unit]


def _group_units(group: list[RostiIOC]) -> list[IndicatorUnit]:
    """The units of one group of IOCs sharing an ``entity_ref`` (converter.py:520)."""
    if len(group) == 1:
        return _single_units(group)
    files = [ioc for ioc in group if ioc.type in FILE_IOC_TYPES]
    network = [ioc for ioc in group if ioc.type in NETWORK_IOC_TYPES]
    single = [
        ioc for ioc in group if ioc.type not in FILE_IOC_TYPES and ioc.type not in NETWORK_IOC_TYPES
    ]
    units: list[IndicatorUnit] = []
    for part, combine in ((files, _combine_files), (network, _combine_network)):
        if len(part) > 1:
            units.extend(combine(part))
        else:
            single.extend(part)
    return [*units, *_single_units(single)]


def ioc_groups(report: RostiReport) -> list[list[RostiIOC]]:
    """IOCs next to each other sharing an ``entity_ref``; the others alone
    (rosti_client/models.py:163)."""
    groups: list[list[RostiIOC]] = []
    for ioc in report.iocs:
        if groups and ioc.entity_ref and ioc.entity_ref == groups[-1][0].entity_ref:
            groups[-1].append(ioc)
        else:
            groups.append([ioc])
    return groups


def indicator_units(report: RostiReport) -> list[IndicatorUnit]:
    """The indicators of the report's IOCs and YARA rules, once each (by pattern),
    with their observables."""
    units: dict[tuple[str, str], IndicatorUnit] = {}
    for group in ioc_groups(report):
        for unit in _group_units(group):
            units.setdefault((unit.pattern_type, unit.pattern), unit)
    for rule in report.yara_rules:
        pattern = rule.rule.strip()
        units.setdefault(
            ("yara", pattern),
            IndicatorUnit(
                name=rule.name,
                pattern=pattern,
                pattern_type="yara",
                iocs=[],
                yara_tags=sorted(set(rule.tags or [])),
                valid_from_day=report.date,
            ),
        )
    return list(units.values())


# --- observables


def observable_key(stix_type: str, props: dict[str, Any]) -> tuple[Any, ...]:
    """Hashable identity of an observable: its type and identifying properties."""
    return (
        stix_type,
        tuple(
            sorted(
                (name, tuple(sorted(value.items())) if isinstance(value, dict) else value)
                for name, value in props.items()
            )
        ),
    )


def stix_observable_key(obj: Any) -> tuple[Any, ...]:
    """``observable_key`` of an observable found in the bundle."""
    props = {name: obj[name] for name in ("value", "name", "hashes") if name in obj}
    return observable_key(obj["type"], props)


def build_observable(spec: ObservableSpec) -> _STIXBase21:
    cls = OBSERVABLE_CLASSES[spec.stix_type]
    return cls(**spec.props)


def observable_specs(report: RostiReport, stix_type: str) -> list[ObservableSpec]:
    """The observables of a STIX type of the report, once each."""
    found: dict[Any, ObservableSpec] = {}
    for unit in indicator_units(report):
        for spec in unit.observables:
            if spec.stix_type == stix_type:
                found.setdefault(observable_key(spec.stix_type, spec.props), spec)
    return list(found.values())


# --- native values


def unique(values: Iterable[str | None]) -> list[str]:
    """Non-empty values, stripped, once each."""
    return list(dict.fromkeys(v.strip() for v in values if v and v.strip()))


def mitre_entries(report: RostiReport, object_type: str) -> list[Any]:
    """The report's MITRE entries of an ``object_type`` with an id and a name."""
    return [
        entry
        for entry in report.mitre_ids or []
        if entry.object_type == object_type and entry.description
    ]


# --- bundle


def objects_of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    """The objects of ``bundle`` of a STIX type (an empty bundle has no ``objects``)."""
    return [obj for obj in bundle.get("objects", []) if obj["type"] == stix_type]


def find_indicator(bundle: Bundle, unit: IndicatorUnit) -> Any | None:
    for obj in objects_of_type(bundle, "indicator"):
        if obj["pattern_type"] == unit.pattern_type and obj["pattern"] == unit.pattern:
            return obj
    return None


def find_observable(bundle: Bundle, spec: ObservableSpec) -> Any | None:
    key = observable_key(spec.stix_type, spec.props)
    for obj in objects_of_type(bundle, spec.stix_type):
        if stix_observable_key(obj) == key:
            return obj
    return None


def relationship(
    relationship_type: str, source: _STIXBase21, target: _STIXBase21, report: RostiReport
) -> Relationship:
    """A relationship dated like the record, without ``start_time``."""
    return Relationship(
        relationship_type=relationship_type,
        source_ref=source["id"],
        target_ref=target["id"],
        **record_dates(report),
    )


def indicator_relationships(
    report: RostiReport, bundle: Bundle, stix_type: str
) -> list[Relationship]:
    """``related-to`` from each indicator to its observables of ``stix_type``
    (the connector's ``based-on``, converter.py:511,561; STIX 2.1 suggests it
    towards observed-data only)."""
    found: dict[tuple[str, str], Relationship] = {}
    for unit in indicator_units(report):
        indicator = find_indicator(bundle, unit)
        if indicator is None:
            continue
        for spec in unit.observables:
            if spec.stix_type != stix_type:
                continue
            observable = find_observable(bundle, spec)
            if observable is not None and (indicator["id"], observable["id"]) not in found:
                found[(indicator["id"], observable["id"])] = relationship(
                    "related-to", indicator, observable, report
                )
    return list(found.values())


def resolves_to_relationships(
    report: RostiReport, bundle: Bundle, address_type: str
) -> list[Relationship]:
    """``resolves-to`` from a domain name to an IP address of ``address_type``
    (converter.py:331,680)."""
    found: dict[tuple[str, str], Relationship] = {}
    for unit in indicator_units(report):
        for domain_spec, address_spec in unit.resolves_to:
            if address_spec.stix_type != address_type:
                continue
            domain = find_observable(bundle, domain_spec)
            address = find_observable(bundle, address_spec)
            if domain is not None and address is not None:
                found.setdefault(
                    (domain["id"], address["id"]),
                    relationship("resolves-to", domain, address, report),
                )
    return list(found.values())


# --- indicator values (converter.py:432-497)


def indicator_types(tags: list[str]) -> list[str]:
    """Indicator types of the tags; sub-tags (``proxy-tor``) map by main tag."""
    if not tags:
        return ["unknown"]
    return sorted({TAG_TO_INDICATOR_TYPE.get(tag.split("-", 1)[0], "malicious-activity") for tag in tags})


def indicator_description(unit: IndicatorUnit) -> str | None:
    """Plain text: the first comment, the false-positive risk of each IOC, then the notes."""
    lines = []
    comment = next((ioc.comment for ioc in unit.iocs if ioc.comment), None)
    if comment:
        lines.append(comment)
    for ioc in unit.iocs:
        if ioc.risk is None:
            continue
        meaning = ioc.risk.meaning or ioc.risk.level
        if meaning is None:
            continue
        subject = "False-positive risk"
        if len(unit.iocs) > 1:
            subject += f" of {ioc.value.strip()}"
        line = f"{subject}: {meaning}"
        if ioc.risk.msg:
            line += f" ({ioc.risk.msg})"
        lines.append(line + ".")
    lines.extend(dict.fromkeys(unit.notes))
    return "\n".join(lines) or None


def indicator_score(unit: IndicatorUnit) -> int | None:
    """Lowest score of the IOCs whose risk level maps to one (converter.py:271,494);
    ``None`` when none does (the connector then uses its ``default_score`` setting)."""
    scores = [
        RISK_LEVEL_TO_SCORE[ioc.risk.level]
        for ioc in unit.iocs
        if ioc.risk is not None and ioc.risk.level in RISK_LEVEL_TO_SCORE
    ]
    return min(scores) if scores else None


def indicator_detection(unit: IndicatorUnit) -> bool:
    """``x_opencti_detection``: every IOC is suitable for IDS; always true for a YARA rule."""
    if unit.pattern_type == "yara":
        return True
    return all(ioc.ids for ioc in unit.iocs)


def indicator_valid_from(unit: IndicatorUnit, report: RostiReport) -> datetime:
    """Earliest IOC date, else the report's date, else its creation date."""
    days = [ioc.date for ioc in unit.iocs if ioc.date is not None]
    if unit.valid_from_day is not None:
        days.append(unit.valid_from_day)
    if days:
        return midnight(min(days))
    return record_dates(report)["created"] if report.date is None else midnight(report.date)


def with_object_refs(bundle: Bundle, report: Any) -> Any:
    """The report with ``object_refs`` listing every other object of the bundle
    (the objects and the relationships, as the connector does, reports_processor.py:372);
    unchanged when the bundle holds nothing else (``object_refs`` cannot be empty)."""
    refs = [obj["id"] for obj in bundle.get("objects", []) if obj["id"] != report["id"]]
    if not refs:
        return report
    values = {name: report[name] for name in report if name != "object_refs"}
    return type(report)(**values, object_refs=refs)
