"""Threat Actor Groups and Malware from Cyble Vision profiles.

Without a profile, the threat is created with its name only. With one, it
gets the description, aliases, dates and types, plus its targets, origin
country and the malware it uses (or the actors using it). Threats named only
inside a profile are created with their name; their own profile is not
fetched, so one lookup never fans out into more.
"""

from __future__ import annotations

from typing import Any

from connector.helpers import (
    MappingContext,
    country,
    from_epoch,
    html_to_text,
    locations_and_sectors,
    names,
    relationship,
    texts,
)
from connectors_sdk.models import Malware, Region, ThreatActorGroup
from connectors_sdk.models.enums import (
    ImplementationLanguage,
    MalwareType,
    RelationshipType,
)

# Cyble malware types -> STIX malware-type vocabulary; others become labels.
MALWARE_TYPES = {
    "adware": MalwareType.ADWARE,
    "backdoor": MalwareType.BACKDOOR,
    "bot": MalwareType.BOT,
    "botnet": MalwareType.BOT,
    "bootkit": MalwareType.BOOTKIT,
    "ddos": MalwareType.DDOS,
    "downloader": MalwareType.DOWNLOADER,
    "dropper": MalwareType.DROPPER,
    "exploitkit": MalwareType.EXPLOIT_KIT,
    "keylogger": MalwareType.KEYLOGGER,
    "ransomware": MalwareType.RANSOMWARE,
    "rat": MalwareType.REMOTE_ACCESS_TROJAN,
    "remoteaccesstrojan": MalwareType.REMOTE_ACCESS_TROJAN,
    "rootkit": MalwareType.ROOTKIT,
    "spyware": MalwareType.SPYWARE,
    "trojan": MalwareType.TROJAN,
    "virus": MalwareType.VIRUS,
    "webshell": MalwareType.WEBSHELL,
    "wiper": MalwareType.WIPER,
    "worm": MalwareType.WORM,
}

# Cyble language values -> STIX implementation-language vocabulary.
LANGUAGES = {
    "bash": ImplementationLanguage.BASH,
    "c": ImplementationLanguage.C,
    "c++": ImplementationLanguage.C_PLUS_PLUS,
    "cpp": ImplementationLanguage.C_PLUS_PLUS,
    "c#": ImplementationLanguage.C_SHARP,
    "csharp": ImplementationLanguage.C_SHARP,
    "go": ImplementationLanguage.GO,
    "golang": ImplementationLanguage.GO,
    "java": ImplementationLanguage.JAVA,
    "js": ImplementationLanguage.JAVASCRIPT,
    "javascript": ImplementationLanguage.JAVASCRIPT,
    "lua": ImplementationLanguage.LUA,
    "perl": ImplementationLanguage.PERL,
    "php": ImplementationLanguage.PHP,
    "powershell": ImplementationLanguage.POWERSHELL,
    "ps1": ImplementationLanguage.POWERSHELL,
    "py": ImplementationLanguage.PYTHON,
    "python": ImplementationLanguage.PYTHON,
    "ruby": ImplementationLanguage.RUBY,
    "swift": ImplementationLanguage.SWIFT,
    "typescript": ImplementationLanguage.TYPESCRIPT,
}


def _key(value: str) -> str:
    return "".join(ch for ch in value.lower() if ch.isalnum())


def _name(profile: dict[str, Any] | None, fallback: str) -> str:
    if profile:
        name = str(profile.get("name") or "").strip()
        if name:
            return name
    return fallback


def _aliases(profile: dict[str, Any], name: str, ioc_name: str) -> list[str] | None:
    """Profile aliases, plus the IOC's spelling when it is a different name."""
    candidates = names(profile.get("aliases_info")) + [ioc_name]
    out: list[str] = []
    seen = {name.lower()}
    for alias in candidates:
        if alias.lower() not in seen:
            seen.add(alias.lower())
            out.append(alias)
    return out or None


def _seen(profile: dict[str, Any], first_key: str | None, last_key: str) -> dict:
    first = from_epoch(profile.get(first_key)) if first_key else None
    last = from_epoch(profile.get(last_key))
    if first and last and last < first:
        last = None
    return {"first_seen": first, "last_seen": last}


def _targets(profile: dict[str, Any], threat, ctx: MappingContext) -> list[Any]:
    out: list[Any] = []
    for target in locations_and_sectors(
        profile.get("target_countries"),
        profile.get("target_regions"),
        profile.get("target_industries"),
        ctx,
    ):
        out += [target, relationship(RelationshipType.TARGETS, threat, target, ctx)]
    return out


def threat_actor_objects(
    ioc_name: str, profile: dict[str, Any] | None, ctx: MappingContext
) -> tuple[ThreatActorGroup, list[Any]]:
    """The Threat Actor Group for a name, and the objects its profile adds."""
    name = _name(profile, ioc_name)
    if not profile:
        return ThreatActorGroup(name=name, **ctx.common), []

    description = html_to_text(profile.get("ai_summary"))
    sponsor = profile.get("sponsor") or {}
    if isinstance(sponsor, dict) and sponsor.get("is_sponsored"):
        sponsor_name = str(sponsor.get("sponsor_name") or "").strip()
        line = f"Sponsor: {sponsor_name}" if sponsor_name else "State sponsored"
        description = f"{description}\n\n{line}" if description else line

    actor = ThreatActorGroup(
        name=name,
        description=description,
        aliases=_aliases(profile, name, ioc_name),
        labels=texts(profile.get("categories")) or None,
        **_seen(profile, "first_seen", "last_seen"),
        **ctx.common,
    )
    objects: list[Any] = []

    origin = country(str(profile.get("origin_country") or ""), ctx)
    if origin is None and str(profile.get("origin_region") or "").strip():
        origin = Region(name=str(profile["origin_region"]).strip(), **ctx.common)
    if origin is not None:
        objects += [
            origin,
            relationship(RelationshipType.LOCATED_AT, actor, origin, ctx),
        ]

    objects += _targets(profile, actor, ctx)

    for malware_name in names(profile.get("tools_malware_info")):
        malware = Malware(name=malware_name, is_family=True, **ctx.common)
        objects += [malware, relationship(RelationshipType.USES, actor, malware, ctx)]
    return actor, objects


def malware_objects(
    ioc_name: str, profile: dict[str, Any] | None, ctx: MappingContext
) -> tuple[Malware, list[Any]]:
    """The Malware for a name, and the objects its profile adds."""
    name = _name(profile, ioc_name)
    if not profile:
        return Malware(name=name, is_family=True, **ctx.common), []

    types: list[MalwareType] = []
    labels: list[str] = []
    for value in texts(profile.get("types")):
        mapped = MALWARE_TYPES.get(_key(value))
        if mapped is None:
            labels.append(value)
        elif mapped not in types:
            types.append(mapped)
    labels += texts(profile.get("platforms"))
    labels += [c for c in texts(profile.get("categories")) if c.lower() != "malware"]
    language = LANGUAGES.get(str(profile.get("language") or "").strip().lower())

    malware = Malware(
        name=name,
        is_family=True,
        description=html_to_text(profile.get("ai_summary")),
        aliases=_aliases(profile, name, ioc_name),
        types=types or None,
        implementation_languages=[language] if language else None,
        labels=list(dict.fromkeys(labels)) or None,
        **_seen(profile, None, "last_used"),
        **ctx.common,
    )
    objects = _targets(profile, malware, ctx)
    for actor_name in names(profile.get("threat_actor_info")):
        actor = ThreatActorGroup(name=actor_name, **ctx.common)
        objects += [actor, relationship(RelationshipType.USES, actor, malware, ctx)]
    return malware, objects
