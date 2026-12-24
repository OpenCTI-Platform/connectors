"""Convert ThreatMon alarms to OpenCTI Incidents (or Case-Incidents).

| ThreatMon alarm                     | OpenCTI                                             |
|-------------------------------------|-----------------------------------------------------|
| `alarmCode` + `title`, `alarmDate`  | Incident `[ThreatMon #<code>] <title>`, `created`; ID from the code only |
| `severity`                          | severity (Information -> low)                       |
| `subCategory` (and title)           | `incident_type` / Case `response_types`              |
| `category`, `subCategory`           | labels                                              |
| `description`, `mitigation`, findings | description (Markdown; secrets and PII masked)    |
| `status`, `source`, dates           | description; `first_seen` / `last_seen`             |
| dashboard link                      | external reference (`external_id` = alarm code)    |
| finding values (phishing domain, URL, e-mail, machine IP, domain) | observables `related-to` the incident |

The status is not a label: OpenCTI adds labels on update and never removes
them, so old status labels would pile up. Passwords, tokens, card data and
identity numbers are masked and never become observables.
"""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

from connector.converters.indicators import DOMAIN_RE, URL_SCHEME_RE, parse_time
from connector.converters.models import AlarmCaseIncident, AlarmIncident
from connectors_sdk.models import (
    URL,
    BaseIdentifiedEntity,
    DomainName,
    EmailAddress,
    ExternalReference,
    IPV4Address,
    IPV6Address,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import TLPLevel

SEVERITIES = {
    "information": "low",
    "informational": "low",
    "info": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
SEVERITY_RANK = {"information": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
CASE_PRIORITIES = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}

# OpenCTI incident type (and Case response type) per ThreatMon subcategory
# code. Other subcategories (attack surface, vulnerabilities, regional
# intelligence...) are `alert`.
INCIDENT_TYPES = {
    "PHISHING_MONITORING": "phishing",
    "BREACH_MONITORING": "data-leak",
    "COMPROMISED_CARD_MONITORING": "data-leak",
    "CODE_REPOSITORY_MONITORING": "data-leak",
    "EXECUTIVE_MONITORING": "data-leak",
    "BOTNET_MONITORING": "compromise",
    "UNDERGROUND_POSTS_MONITORING": "cybercrime",
    "SOCIAL_MEDIA_MONITORING": "reputation-damage",
    "SUSPICIOUS_MOBILE_APP_MONITORING": "reputation-damage",
    "REPUTATION_MONITORING": "reputation-damage",
}
CASE_RESPONSE_TYPES = {"data-leak", "ransomware"}
# Titles that are more specific than their subcategory (lowercase substrings).
TITLE_INCIDENT_TYPES = (
    ("ransomware incident", "ransomware"),
    ("data breach", "data-leak"),
    ("suspicious domain", "typosquatting"),
)


def incident_type_of(alarm: dict[str, Any]) -> str:
    """The OpenCTI incident type of an alarm (`alert` when nothing fits)."""
    sub_category = re.sub(
        r"\W+", "_", str(alarm.get("subCategory") or "").strip().upper()
    ).strip("_")
    kind = INCIDENT_TYPES.get(sub_category, "alert")
    if kind in ("cybercrime", "phishing"):
        title = " ".join(
            str(alarm.get(key) or "") for key in ("title", "alarmType")
        ).lower()
        for needle, specific in TITLE_INCIDENT_TYPES:
            if needle in title:
                return specific
    return kind


# Finding keys whose values become observables (lowercase).
DOMAIN_KEYS = {"phishing domain", "suspicious domain", "domain", "fqdn"}
URL_KEYS = {"phishing url", "redirect url", "url"}
EMAIL_KEYS = {"e-mail", "email", "e-mail address", "email address"}
IP_KEYS = {"machine ip", "ip", "ip address", "attacker ip"}
# Keys holding the company's own assets (the victim side). An Incident's
# related observables are shown by OpenCTI as adversary infrastructure (the
# Diamond view), so these are only linked in Case mode.
ASSET_KEYS = {"domain", "fqdn", "machine ip"}

# Finding keys that are masked, or dropped from the description.
SECRET_KEY_RE = re.compile(
    r"pass(word|wd)?|pwd|secret|token|cookie|session|cvv|credential"
    r"|(api|access|private)[\s_-]?key",
    re.I,
)
CARD_KEY_RE = re.compile(r"card\s*number|\bpan\b", re.I)
PII_KEYS = {"identity", "phone number", "address", "tc no", "national id"}
DROPPED_KEYS = {"screenshot", "findingid"}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,63}$", re.I)
IP_IN_TEXT_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")

MAX_TABLE_ROWS = 20
MAX_CELL_LENGTH = 200
MAX_TEXT_LENGTH = 10_000


@dataclass
class AlarmOptions:
    """How the converter maps the alarms."""

    as_case: bool = False
    tlp_level: TLPLevel = TLPLevel.AMBER_STRICT
    alarm_url: str = (
        "https://dashboard.threatmonit.io/alerts/dashboard?alertCode={alarm_code}"
    )
    max_observables: int = 50


@dataclass
class AlarmResult:
    """The OpenCTI objects of one alarm."""

    objects: list[BaseIdentifiedEntity] = field(default_factory=list)
    skipped: str | None = None
    fingerprint: str | None = None


def alarm_code(alarm: dict[str, Any]) -> int | None:
    """The alarm code as an int (it was a string on some feeds)."""
    try:
        return int(str(alarm.get("alarmCode")).strip())
    except (TypeError, ValueError):
        return None


def severity_rank(value: Any) -> int:
    """0 (information) to 4 (critical); unknown values rank as information."""
    return SEVERITY_RANK.get(_severity_key(value), 0)


def _severity_key(value: Any) -> str:
    text = str(value or "").strip().lower()
    return "information" if text in ("info", "informational") else text


def _loads(value: Any) -> Any:
    """Parse a value that may be JSON or a Python repr in a string."""
    if not isinstance(value, str):
        return value
    for parse in (json.loads, ast.literal_eval):
        try:
            return parse(value)
        except (ValueError, SyntaxError):
            continue
    return value


def finding_rows(alarm: dict[str, Any]) -> list[dict[str, Any]]:
    """The findings as a list of {key: value}, from `details` or else `items`."""
    details = _loads(alarm.get("details"))
    if isinstance(details, dict):
        details = [details]
    rows = (
        [row for row in details or [] if isinstance(row, dict)]
        if isinstance(details, list)
        else []
    )
    if rows:
        return rows
    items = _loads(alarm.get("items"))
    if isinstance(items, list) and items and isinstance(items[0], dict):
        items = [items]  # a single group
    result = []
    for group in items or [] if isinstance(items, list) else []:
        if isinstance(group, list):
            row = {
                str(kv.get("key")): kv.get("value")
                for kv in group
                if isinstance(kv, dict) and kv.get("key") is not None
            }
            if row:
                result.append(row)
    return result


def mask(key: str, value: Any) -> str:
    """Mask secrets, card numbers and identity data; shorten long values."""
    text = "" if value is None else str(value).strip()
    lowered = key.strip().lower()
    if not text:
        return text
    if SECRET_KEY_RE.search(key):
        return text[:2] + "*" * max(len(text) - 2, 4)
    if CARD_KEY_RE.search(key):
        digits = re.sub(r"\D", "", text)
        return "*" * max(len(digits) - 4, 4) + digits[-4:]
    if lowered in PII_KEYS:
        return "[redacted]"
    text = " ".join(text.split())
    return text if len(text) <= MAX_CELL_LENGTH else text[: MAX_CELL_LENGTH - 1] + "…"


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _clip(text: str) -> str:
    text = (text or "").strip()
    return text if len(text) <= MAX_TEXT_LENGTH else text[: MAX_TEXT_LENGTH - 1] + "…"


def _public_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return address if address.is_global else None


class AlarmConverter:
    """Convert ThreatMon alarms to OpenCTI objects."""

    def __init__(self, author: OrganizationAuthor, options: AlarmOptions) -> None:
        """Build the converter."""
        self.author = author
        self.options = options
        self.marking = TLPMarking(level=options.tlp_level)

    def convert(self, alarm: dict[str, Any]) -> AlarmResult:
        """Convert one alarm. Alarms without a code are skipped."""
        code = alarm_code(alarm)
        if code is None:
            return AlarmResult(skipped="no alarm code")
        title = (
            alarm.get("title") or alarm.get("alarmType") or "ThreatMon alarm"
        ).strip()
        name = f"[ThreatMon #{code}] {title}"
        alarm_date = parse_time(alarm.get("alarmDate"))
        updated = parse_time(alarm.get("lastUpdateDate"))
        severity = SEVERITIES.get(_severity_key(alarm.get("severity")), "low")
        rows = finding_rows(alarm)
        url = self.options.alarm_url.format(alarm_code=code)

        labels = [
            value.strip()
            for value in (alarm.get("category"), alarm.get("subCategory"))
            if isinstance(value, str) and value.strip()
        ]
        common: dict[str, Any] = {
            "name": name,
            "description": self._description(alarm, code, rows, url),
            "labels": labels or None,
            "created": alarm_date,
            "external_references": [
                ExternalReference(
                    source_name="ThreatMon", url=url, external_id=str(code)
                )
            ],
            "author": self.author,
            "markings": [self.marking],
        }
        observables = self._observables(rows, include_assets=self.options.as_case)
        incident_type = incident_type_of(alarm)

        objects: list[BaseIdentifiedEntity] = [self.marking]
        if self.options.as_case:
            objects.append(
                AlarmCaseIncident(
                    alarm_code=code,
                    severity=severity,
                    priority=CASE_PRIORITIES[severity],
                    # The Case response type vocabulary only knows these two.
                    response_types=(
                        [incident_type]
                        if incident_type in CASE_RESPONSE_TYPES
                        else None
                    ),
                    objects=observables or None,
                    **common,
                )
            )
            objects.extend(observables)
        else:
            incident = AlarmIncident(
                alarm_code=code,
                severity=severity,
                incident_type=incident_type,
                source="ThreatMon",
                first_seen=alarm_date,
                last_seen=(
                    max(d for d in (alarm_date, updated) if d)
                    if (alarm_date or updated)
                    else None
                ),
                **common,
            )
            objects.append(incident)
            for observable in observables:
                objects.append(observable)
                objects.append(
                    Relationship(
                        type="related-to",
                        source=observable,
                        target=incident,
                        author=self.author,
                        markings=[self.marking],
                    )
                )
        content = {k: v for k, v in alarm.items() if k != "lastUpdateDate"}
        fingerprint = hashlib.sha256(
            json.dumps(content, sort_keys=True, default=str).encode()
        ).hexdigest()
        return AlarmResult(objects=objects, fingerprint=fingerprint)

    def _description(
        self, alarm: dict[str, Any], code: int, rows: list[dict[str, Any]], url: str
    ) -> str:
        def text(key: str) -> str:
            value = alarm.get(key)
            return value.strip() if isinstance(value, str) else ""

        category = " / ".join(v for v in (text("category"), text("subCategory")) if v)
        lines = [f"**ThreatMon alarm {code}**: {text('title')}", ""]
        for label, value in (
            ("Category", category),
            ("Alarm type", text("alarmType")),
            ("Severity", text("severity")),
            ("Status", text("status")),
            ("Source", text("source")),
            ("Alarm date", text("alarmDate")),
            ("Last update", text("lastUpdateDate")),
        ):
            if value:
                lines.append(f"- {label}: {value}")
        lines.append(f"- ThreatMon dashboard: {url}")
        if text("description"):
            lines += ["", _clip(text("description"))]
        if text("mitigation"):
            lines += ["", "### Mitigation", "", _clip(text("mitigation"))]
        if rows:
            lines += ["", self._findings_table(rows)]
        return "\n".join(lines)

    def _findings_table(self, rows: list[dict[str, Any]]) -> str:
        columns: list[str] = []
        for row in rows:
            for key in row:
                if key.strip().lower() not in DROPPED_KEYS and key not in columns:
                    columns.append(key)
        shown = rows[:MAX_TABLE_ROWS]
        title = f"### Findings ({len(rows)})"
        if len(rows) > len(shown):
            title += f", first {len(shown)} shown: see the ThreatMon dashboard for all"
        lines = [title, "", "| " + " | ".join(_cell(c) for c in columns) + " |"]
        lines.append("|" + "---|" * len(columns))
        for row in shown:
            lines.append(
                "| " + " | ".join(_cell(mask(c, row.get(c))) for c in columns) + " |"
            )
        return "\n".join(lines)

    def _observables(
        self, rows: list[dict[str, Any]], include_assets: bool = True
    ) -> list[BaseIdentifiedEntity]:
        found: dict[tuple[str, str], BaseIdentifiedEntity] = {}
        common: dict[str, Any] = {"author": self.author, "markings": [self.marking]}
        for row in rows:
            for key, raw in row.items():
                if len(found) >= self.options.max_observables:
                    return list(found.values())
                lowered = key.strip().lower()
                value = str(raw).strip() if raw is not None else ""
                if not value or SECRET_KEY_RE.search(key):
                    continue
                if lowered in ASSET_KEYS and not include_assets:
                    continue
                if lowered in DOMAIN_KEYS:
                    domain = value.rstrip(".").lower()
                    if DOMAIN_RE.match(domain):
                        found.setdefault(
                            ("domain", domain), DomainName(value=domain, **common)
                        )
                elif lowered in URL_KEYS:
                    if URL_SCHEME_RE.match(value) and " " not in value:
                        found.setdefault(("url", value), URL(value=value, **common))
                elif lowered in EMAIL_KEYS:
                    email = value.lower()
                    if EMAIL_RE.match(email):
                        found.setdefault(
                            ("email", email), EmailAddress(value=email, **common)
                        )
                elif lowered in IP_KEYS:
                    for candidate in IP_IN_TEXT_RE.findall(value) or [value]:
                        if len(found) >= self.options.max_observables:
                            break
                        address = _public_ip(candidate)
                        if isinstance(address, ipaddress.IPv4Address):
                            found.setdefault(
                                ("ip", str(address)),
                                IPV4Address(value=str(address), **common),
                            )
                        elif isinstance(address, ipaddress.IPv6Address):
                            found.setdefault(
                                ("ip", address.compressed),
                                IPV6Address(value=address.compressed, **common),
                            )
        return list(found.values())
