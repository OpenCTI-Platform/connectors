"""Convert ThreatMon TAXII indicators to OpenCTI objects.

This is where the connector differs from the generic TAXII 2 connector. The
ThreatMon server adds `x_threatmon_*` properties to each STIX indicator, and
they are mapped here:

| ThreatMon property                | OpenCTI                                          |
|-----------------------------------|--------------------------------------------------|
| `x_threatmon_score` (0-100)       | indicator and observable score                   |
| `x_threatmon_severity`            | label `severity:<value>`, fallback for the score |
| `x_threatmon_confidence_level`    | label `confidence:<value>`, description          |
| `x_threatmon_status` = inactive   | indicator `revoked`, score 0                     |
| `valid_until`, `x_threatmon_last_seen` | `valid_until` (last seen + TTL per type when missing) |
| `x_threatmon_categories`          | labels                                           |
| `x_threatmon_source`              | labels `source:<value>`                          |
| `x_threatmon_geo_location`        | IP observable `located-at` Country               |
| `x_threatmon_isp`, `_resolved_ips`, `_last_seen` | description                       |
| `x_threatmon_port`                | label `port:<value>` (the pattern keeps the IP)  |

ThreatMon also publishes IP addresses, `ip:port` values, URLs and Ethereum
wallets as `domain-name`: they are re-classified by their shape. The
indicator ID is computed by pycti from a canonical pattern, so the same IOC
published in several collections, or published again later, is one indicator.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from connector.converters.countries import COUNTRY_NAMES
from connector.converters.models import CryptocurrencyWallet, RevocableIndicator
from connectors_sdk.models import (
    URL,
    BaseIdentifiedEntity,
    Country,
    DomainName,
    EmailAddress,
    File,
    IPV4Address,
    IPV6Address,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import HashAlgorithm, TLPLevel

# STIX TLP marking definitions (TLP 1.0 and 2.0), from the least to the most
# restrictive.
TLP_BY_MARKING_ID: dict[str, TLPLevel] = {
    "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9": TLPLevel.WHITE,
    "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487": TLPLevel.CLEAR,
    "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": TLPLevel.GREEN,
    "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb": TLPLevel.GREEN,
    "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": TLPLevel.AMBER,
    "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421": TLPLevel.AMBER,
    "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003": TLPLevel.AMBER_STRICT,
    "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": TLPLevel.RED,
    "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1": TLPLevel.RED,
}
TLP_ORDER = [
    TLPLevel.CLEAR,
    TLPLevel.WHITE,
    TLPLevel.GREEN,
    TLPLevel.AMBER,
    TLPLevel.AMBER_STRICT,
    TLPLevel.RED,
]
# Used when ThreatMon sends no known TLP marking.
DEFAULT_TLP = TLPLevel.AMBER

# Score used when an indicator has no `x_threatmon_score`.
SEVERITY_SCORES = {"critical": 90, "high": 75, "medium": 50, "low": 25}
DEFAULT_SCORE = 50

# ThreatMon IOC lifetime after `last_seen`, used when `valid_until` is missing
# (it is missing on most file hashes).
TTL_BY_TYPE = {
    "IPv4-Addr": timedelta(days=30),
    "IPv6-Addr": timedelta(days=30),
    "Url": timedelta(days=30),
    "Domain-Name": timedelta(days=90),
    "Email-Addr": timedelta(days=90),
    "StixFile": timedelta(days=180),
    "Cryptocurrency-Wallet": timedelta(days=365),
}

HASH_TYPES = {
    "MD5": (HashAlgorithm.MD5, 32),
    "SHA-1": (HashAlgorithm.SHA1, 40),
    "SHA1": (HashAlgorithm.SHA1, 40),
    "SHA-256": (HashAlgorithm.SHA256, 64),
    "SHA256": (HashAlgorithm.SHA256, 64),
    "SHA-512": (HashAlgorithm.SHA512, 128),
    "SHA512": (HashAlgorithm.SHA512, 128),
}

# One STIX comparison, e.g. `[file:hashes.'SHA-256' = 'abc']`.
COMPARISON_RE = re.compile(
    r"^\[\s*([\w-]+):([\w.'\-]+)\s*=\s*'((?:[^'\\]|\\.)*)'\s*\]$"
)
IPV4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$")
DOMAIN_PORT_RE = re.compile(r"^(.+?):(\d{1,5})$")
URL_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://", re.IGNORECASE)
ETH_ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(\*\.)?([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"[a-z0-9-]{2,63}$",
    re.IGNORECASE,
)
HEX_RE = re.compile(r"^[0-9a-f]+$", re.IGNORECASE)


def _not_after(value: datetime | None, limit: datetime) -> datetime | None:
    return min(value, limit) if value else None


class UnsupportedIndicatorError(ValueError):
    """The indicator cannot be mapped to an OpenCTI observable type."""


@dataclass
class ConversionOptions:
    """How the converter maps the ThreatMon indicators."""

    min_score: int = 0
    create_observables: bool = True
    create_locations: bool = True
    tlp_level: TLPLevel | None = None


@dataclass
class ConversionResult:
    """The OpenCTI objects of one ThreatMon indicator."""

    objects: list[BaseIdentifiedEntity] = field(default_factory=list)
    skipped: str | None = None  # why the indicator was skipped
    # What makes this version of the IOC different from another one: the same
    # fingerprint read again (another collection, the lookback) is not re-sent.
    fingerprint: str | None = None
    # The OpenCTI indicator ID (one per pattern) and the TAXII version time of
    # this object (`modified`, else `created`): an older version read again
    # must not overwrite a newer one.
    key: str | None = None
    revision: datetime | None = None


@dataclass
class _Value:
    """A classified IOC value."""

    observable_type: str
    value: str
    hash_algorithm: HashAlgorithm | None = None
    port: int | None = None


def _as_text(value: Any) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def _as_list(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [
        str(item).strip() for item in values if item is not None and str(item).strip()
    ]


def _as_int(value: Any, low: int, high: int) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        number = int(float(value))
    except (TypeError, ValueError):
        return None
    return number if low <= number <= high else None


def parse_time(value: Any) -> datetime | None:
    """Parse a STIX or ThreatMon timestamp (1 to 6 fraction digits, Z or offset)."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00").replace("z", "+00:00")
    text = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _stix_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _ip_or_none(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def classify(object_path: str, property_path: str, raw_value: str) -> _Value:
    """Map one STIX comparison to an OpenCTI observable type.

    Raises:
        UnsupportedIndicatorError: If the value is not a supported IOC.
    """
    value = raw_value.replace("\\'", "'").replace("\\\\", "\\").strip()
    if not value:
        raise UnsupportedIndicatorError("empty value")

    if object_path == "file":
        hash_name = property_path.split(".", 1)[-1].strip("'\"").upper()
        if hash_name not in HASH_TYPES:
            raise UnsupportedIndicatorError(f"unsupported hash {hash_name}")
        algorithm, length = HASH_TYPES[hash_name]
        if len(value) != length or not HEX_RE.match(value):
            raise UnsupportedIndicatorError(f"invalid {hash_name} hash")
        return _Value("StixFile", value.lower(), hash_algorithm=algorithm)

    if object_path == "url":
        if not URL_SCHEME_RE.match(value):
            raise UnsupportedIndicatorError("URL without a scheme")
        return _Value("Url", value)

    if object_path == "email-addr":
        if "@" not in value:
            raise UnsupportedIndicatorError("invalid email address")
        return _Value("Email-Addr", value.lower())

    if object_path in ("ipv4-addr", "ipv6-addr", "domain-name"):
        return _classify_host(object_path, value)

    raise UnsupportedIndicatorError(f"unsupported object {object_path}")


def _classify_host(object_path: str, value: str) -> _Value:
    """Classify a host value by its shape (ThreatMon mixes them in domain-name)."""
    match = IPV4_PORT_RE.match(value)
    if match:
        address, port = match.groups()
        if not isinstance(_ip_or_none(address), ipaddress.IPv4Address):
            raise UnsupportedIndicatorError("invalid IPv4 address")
        return _Value("IPv4-Addr", address, port=_port(port))
    if object_path == "ipv4-addr" and "/" in value:
        try:
            network = ipaddress.IPv4Network(value, strict=False)
        except ValueError as err:
            raise UnsupportedIndicatorError("invalid IPv4 network") from err
        return _Value("IPv4-Addr", str(network))

    host = value
    port = None
    if host.startswith("[") and "]" in host:  # [v6]:port
        host, _, rest = host[1:].partition("]")
        port = _port(rest.lstrip(":")) if rest.startswith(":") else None
    address = _ip_or_none(host)
    if isinstance(address, ipaddress.IPv6Address):
        return _Value("IPv6-Addr", address.compressed, port=port)
    if object_path == "ipv6-addr" and "/" in value:
        try:
            return _Value("IPv6-Addr", str(ipaddress.IPv6Network(value, strict=False)))
        except ValueError as err:
            raise UnsupportedIndicatorError("invalid IPv6 network") from err
    if object_path in ("ipv4-addr", "ipv6-addr"):
        raise UnsupportedIndicatorError("invalid IP address")

    # domain-name: re-classify what is not a domain.
    if URL_SCHEME_RE.match(value):
        return _Value("Url", value)
    if ETH_ADDRESS_RE.match(value):
        return _Value("Cryptocurrency-Wallet", value.lower())
    match = DOMAIN_PORT_RE.match(value)
    if match and _port(match.group(2)):
        value, port = match.group(1), _port(match.group(2))
    domain = value.rstrip(".").lower()
    if not DOMAIN_RE.match(domain):
        raise UnsupportedIndicatorError("invalid domain name")
    return _Value("Domain-Name", domain, port=port)


def _port(value: str | None) -> int | None:
    number = _as_int(value, 1, 65535) if value else None
    return number


def canonical_pattern(item: _Value) -> str:
    """The canonical STIX pattern, so pycti computes a stable indicator ID."""
    quoted = _stix_quote(item.value)
    if item.observable_type == "StixFile":
        return f"[file:hashes.'{item.hash_algorithm.value}' = '{quoted}']"
    stix_type = {
        "IPv4-Addr": "ipv4-addr",
        "IPv6-Addr": "ipv6-addr",
        "Domain-Name": "domain-name",
        "Url": "url",
        "Email-Addr": "email-addr",
        "Cryptocurrency-Wallet": "cryptocurrency-wallet",
    }[item.observable_type]
    return f"[{stix_type}:value = '{quoted}']"


def tlp_of(stix_object: dict[str, Any]) -> TLPLevel:
    """The most restrictive TLP marking of the object (AMBER when unknown)."""
    levels = [
        TLP_BY_MARKING_ID[ref]
        for ref in stix_object.get("object_marking_refs") or []
        if ref in TLP_BY_MARKING_ID
    ]
    if not levels:
        return DEFAULT_TLP
    return max(levels, key=TLP_ORDER.index)


def threatmon_details(stix_object: dict[str, Any]) -> dict[str, Any]:
    """The `x_threatmon_*` properties, cleaned. Any of them can be missing."""
    severity = _as_text(stix_object.get("x_threatmon_severity"))
    confidence = _as_text(stix_object.get("x_threatmon_confidence_level"))
    status = _as_text(stix_object.get("x_threatmon_status"))
    return {
        "score": _as_int(stix_object.get("x_threatmon_score"), 0, 100),
        "severity": severity.lower() if severity else None,
        "confidence_level": confidence.lower() if confidence else None,
        "status": status.lower() if status else None,
        "sources": _as_list(stix_object.get("x_threatmon_source")),
        "categories": _as_list(stix_object.get("x_threatmon_categories")),
        "last_seen": parse_time(stix_object.get("x_threatmon_last_seen")),
        "isp": _as_text(stix_object.get("x_threatmon_isp")),
        "country": _as_text(stix_object.get("x_threatmon_geo_location")),
        "resolved_ips": _as_list(stix_object.get("x_threatmon_resolved_ips")),
        "port": _as_int(stix_object.get("x_threatmon_port"), 1, 65535),
    }


def score_of(details: dict[str, Any]) -> int:
    """The ThreatMon score, or the score of the severity, or 50."""
    if details["score"] is not None:
        return details["score"]
    return SEVERITY_SCORES.get(details["severity"] or "", DEFAULT_SCORE)


def labels_of(
    stix_object: dict[str, Any], details: dict[str, Any], port: int | None
) -> list[str]:
    """The labels: ThreatMon labels and categories, then the prefixed details."""
    labels: list[str] = []
    labels += _as_list(stix_object.get("labels"))
    labels += details["categories"]
    if details["severity"]:
        labels.append(f"severity:{details['severity']}")
    if details["confidence_level"]:
        labels.append(f"confidence:{details['confidence_level']}")
    labels += [f"source:{source}" for source in details["sources"]]
    if port:
        labels.append(f"port:{port}")
    unique: dict[str, str] = {}
    for label in labels:
        unique.setdefault(label.lower(), label)
    return list(unique.values())


def description_of(details: dict[str, Any], port: int | None) -> str:
    """A readable summary of the ThreatMon details.

    It does not name the TAXII collection: the same IOC is published in several
    collections, and the description must not change with the one read last.
    """
    lines = ["Indicator from the ThreatMon IOC feed."]
    if details["severity"]:
        lines.append(f"- Severity: {details['severity'].capitalize()}")
    if details["score"] is not None:
        lines.append(f"- ThreatMon score: {details['score']}")
    if details["confidence_level"]:
        lines.append(f"- Confidence level: {details['confidence_level'].capitalize()}")
    if details["status"]:
        lines.append(f"- Status: {details['status'].capitalize()}")
    if details["categories"]:
        lines.append(f"- Categories: {', '.join(details['categories'])}")
    if details["sources"]:
        lines.append(f"- Reported by: {', '.join(details['sources'])}")
    if port:
        lines.append(f"- Port: {port}")
    if details["country"]:
        lines.append(f"- Country: {details['country']}")
    if details["isp"]:
        lines.append(f"- ISP: {details['isp']}")
    if details["resolved_ips"]:
        lines.append(f"- Resolved IPs: {', '.join(details['resolved_ips'])}")
    if details["last_seen"]:
        lines.append(
            f"- Last seen: {details['last_seen'].strftime('%Y-%m-%dT%H:%M:%SZ')}"
        )
    return "\n".join(lines)


def country_of(code: str | None) -> Country | None:
    """The OpenCTI Country for an ISO 3166-1 alpha-2 code.

    Named like the OpenCTI datasets, so it is the same entity as the country
    already in the platform.
    """
    name = COUNTRY_NAMES.get(code.strip().upper()) if code else None
    return Country(name=name) if name else None


class IndicatorConverter:
    """Convert ThreatMon TAXII indicators to OpenCTI objects."""

    def __init__(self, author: OrganizationAuthor, options: ConversionOptions) -> None:
        """Build the converter.

        Args:
            author: The ThreatMon author identity.
            options: The mapping options.
        """
        self.author = author
        self.options = options
        self._markings: dict[TLPLevel, TLPMarking] = {}

    def marking(self, level: TLPLevel) -> TLPMarking:
        """The (cached) marking object for a TLP level."""
        if level not in self._markings:
            self._markings[level] = TLPMarking(level=level)
        return self._markings[level]

    def convert(self, stix_object: dict[str, Any], now: datetime) -> ConversionResult:
        """Convert one STIX object of a ThreatMon collection.

        Returns:
            The OpenCTI objects, or the reason why the object was skipped.

        Raises:
            UnsupportedIndicatorError: If the pattern is not a supported IOC.
        """
        if stix_object.get("type") != "indicator":
            return ConversionResult(skipped="not an indicator")
        pattern = (stix_object.get("pattern") or "").strip()
        match = COMPARISON_RE.match(pattern)
        if not match or (stix_object.get("pattern_type") or "stix") != "stix":
            raise UnsupportedIndicatorError("unsupported pattern")
        item = classify(*match.groups())

        details = threatmon_details(stix_object)
        score = score_of(details)
        revoked = details["status"] == "inactive"
        # A deactivation always goes through: the score can drop under the
        # minimum when an IOC is deactivated, and the indicator imported while
        # it was active must still be revoked.
        if score < self.options.min_score and not revoked:
            return ConversionResult(skipped="below the minimum score")

        if revoked:
            # OpenCTI applies `revoked` and `valid_until` to an existing
            # indicator only when its score changes (checked on OpenCTI
            # 7.261215.0, decay rules on). 0 also stays under every decay
            # revoke score. The ThreatMon score is kept in the description.
            score = 0
        # ThreatMon dates can be up to a few hours ahead of its clock: no date
        # is kept in the future (STIX needs modified >= created, and a revoked
        # indicator must not stay valid until its future valid_from).
        created = _not_after(parse_time(stix_object.get("created")), now)
        valid_from = (
            _not_after(parse_time(stix_object.get("valid_from")), now) or created or now
        )
        source_valid_until = parse_time(stix_object.get("valid_until"))
        if source_valid_until is None:
            base = details["last_seen"] or valid_from
            source_valid_until = base + TTL_BY_TYPE[item.observable_type]
        if revoked:
            valid_until = min(source_valid_until, now)
        elif source_valid_until <= now:
            return ConversionResult(skipped="expired")
        else:
            valid_until = source_valid_until
        if valid_until <= valid_from:
            # STIX requires valid_until > valid_from.
            valid_until = valid_from + timedelta(seconds=1)

        port = item.port or details["port"]
        labels = labels_of(stix_object, details, port)
        description = description_of(details, port)
        marking = self.marking(self.options.tlp_level or tlp_of(stix_object))
        indicator_types = _as_list(stix_object.get("indicator_types")) or [
            "malicious-activity"
        ]

        indicator = RevocableIndicator(
            name=item.value,
            pattern=canonical_pattern(item),
            pattern_type="stix",
            main_observable_type=item.observable_type,
            description=description,
            indicator_types=indicator_types,
            valid_from=valid_from,
            valid_until=valid_until,
            # Only `True` is sent: stix2 drops `revoked: false` when serializing.
            revoked=True if revoked else None,
            score=score,
            labels=labels,
            # Observables are built here (with the ThreatMon details), not by the platform.
            create_observables=False,
            created=created,
            author=self.author,
            markings=[marking],
        )
        objects: list[BaseIdentifiedEntity] = [marking, indicator]

        if self.options.create_observables:
            observable = self._observable(item, score, labels, description, marking)
            objects.append(observable)
            objects.append(
                Relationship(
                    type="based-on",
                    source=indicator,
                    target=observable,
                    author=self.author,
                    markings=[marking],
                )
            )
            country = (
                country_of(details["country"])
                if self.options.create_locations
                and item.observable_type in ("IPv4-Addr", "IPv6-Addr")
                else None
            )
            if country:
                objects.append(country)
                objects.append(
                    Relationship(
                        type="located-at",
                        source=observable,
                        target=country,
                        author=self.author,
                        markings=[marking],
                    )
                )
        fingerprint = "|".join(
            [
                indicator.pattern,
                str(score),
                str(revoked),
                # The source value: `valid_until` of a revoked IOC moves with now.
                source_valid_until.isoformat(),
                marking.level.value,
                description,
                ",".join(sorted(labels)),
            ]
        )
        return ConversionResult(
            objects=objects,
            fingerprint=fingerprint,
            key=indicator.id,
            revision=parse_time(stix_object.get("modified"))
            or parse_time(stix_object.get("created")),
        )

    def _observable(
        self,
        item: _Value,
        score: int,
        labels: list[str],
        description: str,
        marking: TLPMarking,
    ) -> BaseIdentifiedEntity:
        common: dict[str, Any] = {
            "score": score,
            "labels": labels,
            "description": description,
            "author": self.author,
            "markings": [marking],
        }
        if item.observable_type == "StixFile":
            return File(hashes={item.hash_algorithm: item.value}, **common)
        model = {
            "IPv4-Addr": IPV4Address,
            "IPv6-Addr": IPV6Address,
            "Domain-Name": DomainName,
            "Url": URL,
            "Email-Addr": EmailAddress,
            "Cryptocurrency-Wallet": CryptocurrencyWallet,
        }[item.observable_type]
        return model(value=item.value, **common)
