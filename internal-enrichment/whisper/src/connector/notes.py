"""Render graph data as the text of the Notes attached to the seed.

Every function returns the Note body, or ``""`` when there is nothing worth
telling an analyst. Returned strings are third-party text, so each value is
folded onto one line and capped before it goes into a Note.
"""

from datetime import UTC, datetime

from connector.catalog import CATALOG_RECIPES
from connector.queries import THREAT_FLAG_FIELDS, VARIANT_CAP

# How the Notes treat a threat level follows the contract every Whisper
# connector shares (https://www.whisper.security/docs/integrations/contract):
# UNKNOWN means "not assessed" and is said so, a level the graph did not return
# is left out, and a level is read together with its coverage.
_NO_THREAT_LEVELS = frozenset({"", "NONE", "UNKNOWN"})

NOT_ASSESSED = (
    "Not assessed (UNKNOWN): Whisper holds no data on this. "
    "That is not a clean result."
)

_COVERAGE_MEANING: dict[str, str] = {
    "known-clean": "a source assessed it and found it clean",
    "unassessed": "no source has assessed it, which is not the same as clean",
    "malicious-evidenced": "at least one source holds evidence against it",
    "ambiguous": "the evidence points both ways, so a person should decide",
    "listing-stopped": "it was listed before and no source lists it now",
}

_VERDICT_CAVEAT = (
    "The Whisper verdict is supporting evidence, not proof. "
    "Corroborate it before you act on it."
)


def text(value: object, limit: int = 200) -> str:
    """Fold a value onto one line, capped at ``limit`` characters."""
    folded = " ".join(str(value).split())
    if len(folded) > limit:
        return folded[:limit].rstrip() + " [truncated]"
    return folded


def join(values: object, cap: int = 25) -> str:
    """Render a list as one capped, comma-separated line."""
    items = values if isinstance(values, list) else [values]
    shown = [_item(item) for item in items[:cap]]
    if len(items) > cap:
        shown.append(f"+{len(items) - cap} more")
    return ", ".join(shown)


def _item(value: object) -> str:
    if isinstance(value, dict):
        return text(" ".join(f"{k}={v}" for k, v in value.items() if v is not None))
    return text(value)


def has_signal(level: object) -> bool:
    """Whether a threat level points at a threat."""
    return str(level or "").upper() not in _NO_THREAT_LEVELS


def _is_unknown(level: object) -> bool:
    return str(level).upper() == "UNKNOWN"


def iso_time(epoch_ms: object, *, date_only: bool = False) -> str | None:
    """A millisecond timestamp in ISO 8601 UTC, ``None`` when absent."""
    if isinstance(epoch_ms, bool) or not isinstance(epoch_ms, (int, float)):
        return None
    if epoch_ms <= 0:
        return None
    try:
        moment = datetime.fromtimestamp(epoch_ms / 1000, tz=UTC)
    except (ValueError, OSError, OverflowError):
        return None  # out of range: same as absent
    return moment.strftime("%Y-%m-%d" if date_only else "%Y-%m-%dT%H:%M:%SZ")


def _epoch(value: object) -> float:
    return value if isinstance(value, (int, float)) else 0


def _number(value: object) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return f"{value:,.0f}"


def _score(value: object) -> str:
    """`` (score 12.5)``, or nothing when the graph gave no number."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return ""
    return f" (score {round(value, 1):g})"


def _dicts(value: object) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


# --- Threat evidence --------------------------------------------------------


def threat_evidence(row: dict) -> str:
    """The verdict, the lists behind it, and any threat attribution.

    The kinds of listing are kept apart, because only the first is evidence
    against the indicator itself: threat feeds naming it, listings of *names*
    that merely resolve to it, and lists that are not about threats. A public
    DNS resolver collects dozens of the second kind. A threat feed the graph
    did not classify is said to be just that.
    """
    feeds = _dicts(row.get("feeds"))
    direct = [f for f in feeds if f.get("listingClass") == "threat"]
    derived = [
        f for f in feeds if f.get("attributionOnly") and f.get("isThreat") is not False
    ]
    unclassified = [
        f
        for f in feeds
        if f.get("isThreat") and not f.get("listingClass") and f not in derived
    ]
    known = [*direct, *derived, *unclassified]
    neutral = [f for f in feeds if f not in known]
    actors = _dicts(row.get("actors"))
    techniques = _dicts(row.get("techniques"))
    level = row.get("verdictLevel")

    unread = _unread_sources(row.get("coverage"))
    if not (has_signal(level) or known or actors or techniques or unread):
        return ""

    lines: list[str] = []
    if level and not _is_unknown(level):
        lines.append(_verdict_line(row))
    first = iso_time(row.get("threatFirstSeen"))
    last = iso_time(row.get("threatLastSeen"))
    if first or last:
        lines.append(f"First listed: {first or '?'}. Last listed: {last or '?'}")
    flags = [flag.removeprefix("is") for flag in THREAT_FLAG_FIELDS if row.get(flag)]
    if flags:
        lines.append(f"Categories: {', '.join(flags)}")
    lines.extend(_feed_block("Threat feeds naming it", direct))
    lines.extend(_feed_block("Threat feeds naming a host that resolves to it", derived))
    lines.extend(
        _feed_block(
            "Threat feeds that name it or a host that resolves to it "
            "(Whisper did not say which)",
            unclassified,
        )
    )
    lines.extend(_feed_block("Other lists, not about threats", neutral))
    if actors:
        lines.append("Threat actors: " + join([_entity(a) for a in actors]))
    if techniques:
        listed = join([_entity(t) for t in techniques], cap=10)
        lines.append(f"ATT&CK techniques tagged on it or its actors: {listed}")
    if row.get("truncated"):
        lines.append(f"Whisper holds more than shown for: {join(row['truncated'])}")
    if unread:
        lines.append(
            f"Whisper could not read its {join(unread)} data, so nothing here "
            "says there are none."
        )
    return "\n".join([*lines, "", _VERDICT_CAVEAT])


def _unread_sources(coverage: object) -> list[str]:
    """The parts of the threat context the server could not read."""
    if not isinstance(coverage, dict):
        return []
    parts = ("feeds", "actors", "techniques")
    return [part for part in parts if coverage.get(part) == "unavailable"]


def _verdict_line(row: dict) -> str:
    level = text(row.get("verdictLevel"), 40)
    line = f"Whisper verdict: {level}{_score(row.get('verdictScore'))}"
    meaning = _COVERAGE_MEANING.get(str(row.get("verdictCoverage")))
    if meaning:
        line += f": {meaning}"
    if row.get("verdictBlocking"):
        line += ", strong enough to block on"
    if row.get("verdictAdvisory") == "url-scoped-listing":
        line += ". The listings concern single URLs on it, not the whole host"
    return line


def _feed_block(title: str, feeds: list[dict], cap: int = 25) -> list[str]:
    if not feeds:
        return []
    lines = [f"{title} ({len(feeds)}):"]
    for feed in feeds[:cap]:
        line = f"  - {text(feed.get('name') or feed.get('feedId'))}"
        details = [text(feed["category"])] if feed.get("category") else []
        last = iso_time(feed.get("lastSeen"), date_only=True)
        if last:
            details.append(f"last listed {last}")
        lines.append(f"{line} ({', '.join(details)})" if details else line)
    if len(feeds) > cap:
        lines.append(f"  - +{len(feeds) - cap} more")
    return lines


def _entity(value: dict) -> str:
    name, ref = value.get("name"), value.get("id")
    return f"{name} ({ref})" if name and ref else str(name or ref)


# --- Catalog procedures -----------------------------------------------------


def catalog_assessment(results: dict[str, list[dict]], procedures: list[str]) -> str:
    """Who operates the seed and how the graph scores it.

    ``procedures`` lists every procedure that applies, so the footer does not
    change when one of them fails for a moment.
    """
    lines = [
        *_identify_lines(_first(results.get("whisper.identify"))),
        *_assess_lines(_first(results.get("whisper.assess"))),
        *_explain_lines(_first(results.get("whisper.explain"))),
    ]
    # Both procedures say UNKNOWN in the same words, so say it once.
    lines = list(dict.fromkeys(lines))
    if not lines:
        return ""
    recipes = " | ".join(f"{r.title} ({r.docs_url})" for r in CATALOG_RECIPES)
    return "\n".join(
        [
            *lines,
            "",
            f"Procedures: {', '.join(sorted(procedures))}",
            f"Recipes: {recipes}",
            "",
            _VERDICT_CAVEAT,
        ]
    )


def _first(rows: list[dict] | None) -> dict:
    return rows[0] if rows else {}


def _identify_lines(row: dict) -> list[str]:
    name = row.get("canonical_name")
    if not name:
        return []
    line = f"Operator (whisper.identify): {text(name)}"
    if row.get("category"):
        line += f", {text(row['category'], 100)}"
    if row.get("roles"):
        line += f"; roles: {join(row['roles'])}"
    confidence = row.get("confidence")
    if isinstance(confidence, (int, float)):
        line += f"; confidence {confidence:.2f}"
    return [line]


def _assess_lines(row: dict) -> list[str]:
    band = row.get("band")
    if not band:
        return []
    if _is_unknown(band):
        return [NOT_ASSESSED]
    line = f"Posture (whisper.assess): {text(band, 40)}"
    if row.get("label"):
        line += f", {text(row['label'], 100)}"
    lines = [line + _coverage(row)]
    if row.get("evidence"):
        lines.append(f"  Evidence: {join(row['evidence'])}")
    return lines


def _coverage(row: dict) -> str:
    coverage = row.get("coverage")
    if not coverage or coverage == "not-applicable":
        return ""
    meaning = _COVERAGE_MEANING.get(str(coverage))
    return f"; coverage {text(coverage, 100)}" + (f" ({meaning})" if meaning else "")


def _explain_lines(row: dict) -> list[str]:
    if not row.get("level"):
        return []
    if _is_unknown(row["level"]):
        return [NOT_ASSESSED]
    level = text(row["level"], 40)
    score = _score(row.get("verdictScore"))
    lines = [f"Score (whisper.explain): {level}{score}{_coverage(row)}"]
    if row.get("explanation"):
        lines.append(f"  {text(row['explanation'], 2000)}")
    return lines


# --- Domain -----------------------------------------------------------------


def domain_profile(row: dict) -> str:
    """Registration, mail authentication and popularity of a domain."""
    lines: list[str] = []
    if row.get("companyName"):
        lines.append(f"Company: {text(row['companyName'])}")
    registered = iso_time(row.get("registrationDate"), date_only=True)
    expires = iso_time(row.get("expirationDate"), date_only=True)
    if registered:
        lines.append(f"Registered: {registered}")
    if expires:
        lines.append(f"Registration expires: {expires}")
    if row.get("domainStatus"):
        lines.append(f"Domain status: {join(row['domainStatus'])}")
    mail = [
        _mail_control("SPF", row.get("hasSpf"), row.get("spfAll")),
        _mail_control("DMARC", row.get("hasDmarc"), row.get("dmarcPolicy")),
        _mail_control("DKIM", row.get("hasDkim")),
        _mail_control("MTA-STS", row.get("hasMtaSts")),
    ]
    if any(mail):
        lines.append(f"Mail authentication: {', '.join(m for m in mail if m)}")
    rank = _number(row.get("popularityRank"))
    if rank:
        lines.append(f"Popularity rank: {rank}")
    return "\n".join(lines)


def _mail_control(name: str, present: object, policy: object = None) -> str | None:
    # None means the graph has not looked, which is not the same as "missing".
    if not isinstance(present, bool):
        return None
    if not present:
        return f"{name} missing"
    return f"{name} {text(policy, 40)}" if policy else f"{name} present"


def spf_policy(rows: list[dict]) -> str:
    """SPF mechanisms grouped by kind."""
    mechanisms: dict[str, set[str]] = {}
    for row in rows:
        kind = str(row.get("rel") or "").removeprefix("SPF_").lower()
        if kind and row.get("name"):
            mechanisms.setdefault(kind, set()).add(str(row["name"]))
    return "\n".join(f"{k}: {join(sorted(mechanisms[k]))}" for k in sorted(mechanisms))


def phone_contacts(numbers: list[str]) -> str:
    return "\n".join(f"  - {text(n)}" for n in sorted(set(numbers)))


def lookalikes(rows: list[dict]) -> str:
    """Registered lookalike domains, most similar first."""
    found = [row for row in rows if row.get("variant")]
    if not found:
        return ""
    lines = [
        "Registered domains that look like this one. Registration alone is not "
        "a sign of abuse: check each one before you act.",
        "",
    ]
    for row in found[:VARIANT_CAP]:
        line = f"  - {text(row['variant'])}"
        method = str(row.get("method") or "").replace("_", " ").lower()
        confidence = row.get("confidence")
        details = [text(method)] if method else []
        if isinstance(confidence, (int, float)):
            details.append(f"similarity {confidence:.2f}")
        lines.append(f"{line} ({', '.join(details)})" if details else line)
    if len(found) > VARIANT_CAP:
        lines.append(f"Showing the {VARIANT_CAP} most similar; there are more.")
    return "\n".join(lines)


def past_dns(rows: list[dict], cap: int = 50) -> str:
    """DNS records that no longer hold, newest first."""
    past = [r for r in rows if r.get("current") is False and r.get("value")]
    if not past:
        return ""
    past.sort(
        key=lambda r: (
            -(_epoch(r.get("lastObserved")) or _epoch(r.get("endedNoLaterThan"))),
            str(r.get("rrtype")),
            str(r["value"]),
        )
    )
    lines = [
        "Not in the latest DNS answer Whisper observed. Load-balanced names "
        "rotate, so a recent entry can come back.",
        "",
    ]
    for row in past[:cap]:
        line = f"  - {text(row.get('rrtype'), 20)} {text(row['value'])}"
        first = iso_time(row.get("firstObserved"), date_only=True)
        last = iso_time(row.get("lastObserved"), date_only=True)
        ended = iso_time(row.get("endedNoLaterThan"), date_only=True)
        if first and last:
            line += f" (seen {first} to {last})"
        elif ended:
            line += f" (gone by {ended})"
        lines.append(line)
    if len(past) > cap:
        lines.append(f"  - +{len(past) - cap} more")
    return "\n".join(lines)


def invalid_hostnames(names: dict[str, str]) -> str:
    """DNS names OpenCTI rejects as observables, with their graph edge type."""
    if not names:
        return ""
    return "\n".join(
        [
            "Whisper also holds these DNS names. OpenCTI does not accept them as "
            "Domain-Name observables because they do not conform to RFC 1035.",
            "",
            *(f"  - {text(name)} ({edge})" for name, edge in names.items()),
        ]
    )


# --- Networks ---------------------------------------------------------------


def network_context(announcers: list[dict], static_prefixes: list[str]) -> str:
    """Who announces the address, from which prefix, and how it looks in BGP."""
    lines: list[str] = []
    if len(announcers) > 1:
        lines.append(f"Announced by {len(announcers)} networks:")
    for announcer in announcers:
        name = f"AS{announcer['number']}"
        if announcer.get("orgName"):
            name += f" ({text(announcer['orgName'])})"
        if len(announcers) == 1:
            lines.append(f"Announced by: {name}")
            indent = ""
        else:
            lines.append(f"  - {name}")
            indent = "    "
        lines.extend(f"{indent}{line}" for line in _prefix_lines(announcer))
    announced = {a.get("prefix") for a in announcers}
    static = sorted(set(static_prefixes) - announced)
    if static:
        lines.append(f"Registered prefix: {', '.join(static)}")
    return "\n".join(lines)


def _prefix_lines(announcer: dict) -> list[str]:
    lines: list[str] = []
    if announcer.get("prefix"):
        lines.append(f"Announced prefix: {text(announcer['prefix'], 60)}")
    flags = [
        name
        for name, field in (
            ("anycast", "isAnycast"),
            ("announced by several networks (MOAS)", "isMoas"),
            ("withdrawn", "isWithdrawn"),
        )
        if announcer.get(field)
    ]
    if announcer.get("rpkiStatus"):
        flags.append(f"RPKI {text(announcer['rpkiStatus'], 40)}")
    if flags:
        lines.append(f"Routing: {', '.join(flags)}")
    if has_signal(announcer.get("threatLevel")):
        level = text(announcer["threatLevel"], 40)
        score = _score(announcer.get("threatScore"))
        lines.append(f"Prefix threat level: {level}{score}")
    return lines


def as_profile(row: dict) -> str:
    """Operator, size and share of listed addresses of an AS."""
    lines: list[str] = []
    for title, field in (
        ("Operator", "orgName"),
        ("Registry", "rir"),
        ("Network type", "networkInfoType"),
        ("Scope", "networkScope"),
    ):
        if row.get(field):
            lines.append(f"{title}: {text(row[field])}")
    registered = iso_time(row.get("registrationDate"), date_only=True)
    if registered:
        lines.append(f"Registered: {registered}")
    for title, field in (
        ("CAIDA AS rank", "asRank"),
        ("Routed prefixes", "routedPrefixes"),
        ("Announced IPv4 addresses", "announcedIpv4"),
    ):
        number = _number(row.get(field))
        if number:
            lines.append(f"{title}: {number}")
    listed = _number(row.get("listedIps"))
    if listed:
        line = f"Addresses on threat lists: {listed}"
        ratio = row.get("densityRatio")
        if isinstance(ratio, (int, float)):
            line += f" ({ratio:.3%} of announced)"
        lines.append(line)
    if has_signal(row.get("memberMaxThreatLevel")):
        level = text(row["memberMaxThreatLevel"], 40)
        lines.append(f"Highest threat level among its prefixes: {level}")
    return "\n".join(lines)
