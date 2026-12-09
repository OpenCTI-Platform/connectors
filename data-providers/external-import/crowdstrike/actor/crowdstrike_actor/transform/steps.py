"""Bundle steps: the context of the intrusion set (actor/builder.py:325 build).

Each step finds the intrusion set in the bundle, reads its ``x_temporary_*``
values, and returns a new bundle with the previous objects plus its own. The
objects it builds take the intrusion set's ``created`` and ``modified``.
"""

import re
from collections.abc import Iterable
from typing import Any, ClassVar

from shared.stix_extensions import ALIASES, AliasesExtension, SharedExtension, bundle_header
from shared.transformer import BundleTransformer, Criticality
from stix2 import Bundle
from stix2.v21 import AttackPattern, ExternalReference, Identity, Location, Malware, Relationship
from stix2.v21.vocab import INDUSTRY_SECTOR, REGION

from crowdstrike_actor.transform.initial import (
    DEVELOPS_THREATS,
    ORIGINS,
    TARGET_COUNTRIES,
    TARGET_INDUSTRIES,
    TTP_IDS,
    USES_THREATS,
)

INTRUSION_SET = "intrusion-set"
TEMPORARY_PREFIX = "x_temporary_"


def _vocabulary_value(vocabulary: Iterable[str], *candidates: str | None) -> str | None:
    """The first candidate that, lowercased and hyphenated, is in the vocabulary."""
    allowed = set(vocabulary)
    for candidate in candidates:
        if candidate:
            value = re.sub(r"[^a-z0-9]+", "-", candidate.lower()).strip("-")
            if value in allowed:
                return value
    return None


def _main_object(bundle: Bundle) -> Any:
    for obj in bundle.objects:
        if obj["type"] == INTRUSION_SET:
            return obj
    raise ValueError("The bundle holds no intrusion set")


def _is_custom(obj: Any) -> bool:
    return any(key.startswith(TEMPORARY_PREFIX) for key in obj)


def _header_objects(bundle: Bundle, extensions: Iterable[SharedExtension]) -> list[Any]:
    """The shared identity and extension definitions the bundle does not hold yet."""
    held = {obj["id"] for obj in bundle.objects}
    return [obj for obj in bundle_header(extensions) if obj["id"] not in held]


def _extended(bundle: Bundle, objects: list[Any], extensions: Iterable[SharedExtension] = ()) -> Bundle:
    """A new bundle: the previous objects, then the missing header, then ``objects``."""
    if not objects:
        return bundle
    previous = list(bundle.objects)
    everything = [*previous, *_header_objects(bundle, extensions), *objects]
    return Bundle(objects=everything, allow_custom=any(_is_custom(obj) for obj in previous))


def _relationship(
    relationship_type: str,
    source: Any,
    target: Any,
    dates: Any,
    with_activity: bool = False,
) -> Relationship:
    """A relationship dated like the intrusion set ``dates`` (utils:716)."""
    times: dict[str, Any] = {}
    if with_activity:
        times = {
            "start_time": dates.get("first_seen"),
            "stop_time": dates.get("last_seen"),
        }
    return Relationship(
        relationship_type=relationship_type,
        source_ref=source["id"],
        target_ref=target["id"],
        created=dates["created"],
        modified=dates["modified"],
        **{key: value for key, value in times.items() if value is not None},
    )


class _LocationsStep(BundleTransformer):
    """Regions and countries from CrowdStrike entities (utils:1063)."""

    source: ClassVar[str]
    relationship_type: ClassVar[str]
    with_activity: ClassVar[bool]

    def convert(self, bundle: Bundle) -> Bundle:
        intrusion_set = _main_object(bundle)
        entities = intrusion_set.get(self.source) or []
        existing = {
            _location_key(obj): obj for obj in bundle.objects if obj["type"] == "location"
        }
        added: list[Any] = []
        relationships: list[Any] = []
        for entity in entities:
            slug, value = entity.get("slug"), entity.get("value")
            if slug is None or value is None or slug == "unknown":
                continue
            location = _location(slug, value)
            key = _location_key(location)
            if key in existing:
                location = existing[key]
            else:
                location = _dated(location, intrusion_set)
                existing[key] = location
                added.append(location)
            relationships.append(
                _relationship(
                    self.relationship_type, intrusion_set, location, intrusion_set, self.with_activity
                )
            )
        extensions = [ALIASES] if any("extensions" in obj for obj in added) else []
        return _extended(bundle, [*added, *_unique(relationships)], extensions)


def _location(slug: str, value: str) -> dict[str, Any]:
    """Properties of a region (slug longer than 2) or a country (utils:669, 688)."""
    if len(slug) > 2:
        region = _vocabulary_value(REGION, slug, value) or slug
        return {"name": value, "region": region}
    code = slug.upper()
    return {"name": value, "country": code, "extensions": {ALIASES.id: AliasesExtension(aliases=[code])}}


def _location_key(location: Any) -> tuple[str, str, str]:
    return (location["name"], location.get("region") or "", location.get("country") or "")


def _dated(properties: dict[str, Any], intrusion_set: Any) -> Location:
    return Location(created=intrusion_set["created"], modified=intrusion_set["modified"], **properties)


def _unique(relationships: list[Any]) -> list[Any]:
    """One relationship per target: a location listed twice is linked once."""
    seen: set[str] = set()
    unique = []
    for relationship in relationships:
        if relationship["target_ref"] not in seen:
            seen.add(relationship["target_ref"])
            unique.append(relationship)
    return unique


class AddOriginLocations(_LocationsStep):
    """``origins`` -> locations the intrusion set ``originates-from`` (builder.py:213)."""

    source = ORIGINS
    relationship_type = "originates-from"
    with_activity = False


class AddTargetedLocations(_LocationsStep):
    """``target_countries`` -> locations the intrusion set ``targets`` (builder.py:222)."""

    source = TARGET_COUNTRIES
    relationship_type = "targets"
    with_activity = True


class AddTargetedSectors(BundleTransformer):
    """``target_industries`` -> sectors the intrusion set ``targets`` (builder.py:236)."""

    def convert(self, bundle: Bundle) -> Bundle:
        intrusion_set = _main_object(bundle)
        names = list(dict.fromkeys(intrusion_set.get(TARGET_INDUSTRIES) or []))
        objects: list[Any] = []
        for name in names:
            sector = _vocabulary_value(INDUSTRY_SECTOR, name)
            identity = Identity(
                name=name,
                identity_class="class",
                sectors=[sector] if sector else None,
                created=intrusion_set["created"],
                modified=intrusion_set["modified"],
            )
            objects.append(identity)
            objects.append(_relationship("targets", intrusion_set, identity, intrusion_set, True))
        return _extended(bundle, objects)


def technique_ids(ttp_ids: Iterable[Any]) -> list[str]:
    """ATT&CK technique ids of ``<actor>_<tactic>_<technique>`` entries (importer.py:303)."""
    techniques: dict[str, None] = {}
    for ttp_id in ttp_ids:
        if not isinstance(ttp_id, str):
            continue
        parts = ttp_id.split("_")
        if len(parts) >= 3 and parts[2].startswith("T"):
            techniques[parts[2]] = None
    return list(techniques)


class AddAttackPatterns(BundleTransformer):
    """ATT&CK techniques -> attack patterns the intrusion set ``uses`` (importer.py:278)."""

    def convert(self, bundle: Bundle) -> Bundle:
        intrusion_set = _main_object(bundle)
        objects: list[Any] = []
        for technique_id in technique_ids(intrusion_set.get(TTP_IDS) or []):
            attack_pattern = AttackPattern(
                name=technique_id,
                external_references=[
                    ExternalReference(source_name="mitre-attack", external_id=technique_id)
                ],
                created=intrusion_set["created"],
                modified=intrusion_set["modified"],
            )
            objects.append(attack_pattern)
            objects.append(_relationship("uses", intrusion_set, attack_pattern, intrusion_set, True))
        return _extended(bundle, objects)


class AddMalware(BundleTransformer):
    """Malware families: the intrusion set ``uses`` them, developed ones are
    ``authored-by`` it (importer.py:216, builder.py:393). The connector logs
    and goes on when this fails: nice to have."""

    criticality = Criticality.NICE_TO_HAVE

    def convert(self, bundle: Bundle) -> Bundle:
        intrusion_set = _main_object(bundle)
        uses = list(intrusion_set.get(USES_THREATS) or [])
        develops = list(intrusion_set.get(DEVELOPS_THREATS) or [])
        malware: dict[str, Any] = {}
        for family in dict.fromkeys([*uses, *develops]):
            malware[family] = Malware(
                name=family,
                is_family=True,
                created=intrusion_set["created"],
                modified=intrusion_set["modified"],
            )
        relationships = [
            _relationship("uses", intrusion_set, malware[family], intrusion_set, True)
            for family in uses
        ] + [
            _relationship("authored-by", malware[family], intrusion_set, intrusion_set)
            for family in develops
        ]
        return _extended(bundle, [*malware.values(), *relationships])
