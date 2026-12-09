"""Bundle steps: the context of the intrusion set (actor/builder.py:325 build).

Each step loads the bundle in a ``stix2.MemoryStore``, finds the intrusion set
and reads its ``x_temporary_*`` values, adds its objects to the store, and
returns the store's objects as a new bundle. The objects it builds take the
intrusion set's ``created`` and ``modified``.

The store deduplicates by id only: an object found in the bundle is reused
(queried before being built), and a relationship is added only when the store
holds none of the same type between the same objects.
"""

import re
from collections.abc import Iterable
from typing import Any, ClassVar

from shared.stix_extensions import ALIASES, AliasesExtension, bundle_header
from shared.transformer import BundleTransformer, Criticality
from stix2 import Bundle, Filter, MemoryStore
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


def _vocabulary_value(vocabulary: Iterable[str], *candidates: str | None) -> str | None:
    """The first candidate that, lowercased and hyphenated, is in the vocabulary."""
    allowed = set(vocabulary)
    for candidate in candidates:
        if candidate:
            value = re.sub(r"[^a-z0-9]+", "-", candidate.lower()).strip("-")
            if value in allowed:
                return value
    return None


def _store(bundle: Bundle) -> MemoryStore:
    """The bundle's objects in a store; ``x_temporary_*`` properties are kept."""
    return MemoryStore(bundle, allow_custom=True)


def _main_object(store: MemoryStore) -> Any:
    found = store.query([Filter("type", "=", INTRUSION_SET)])
    if not found:
        raise ValueError("The bundle holds no intrusion set")
    return found[0]


def _bundle(store: MemoryStore) -> Bundle:
    """The store's objects as a bundle, the intrusion set's ``x_temporary_*`` included."""
    return Bundle(objects=store.query(), allow_custom=True)


def _link(
    store: MemoryStore,
    relationship_type: str,
    source: Any,
    target: Any,
    dates: Any,
    with_activity: bool = False,
) -> None:
    """Add a relationship dated like the intrusion set ``dates`` (utils:716),
    unless the store holds one of this type from ``source`` to ``target``."""
    existing = store.relationships(source, relationship_type, source_only=True)
    if any(relationship["target_ref"] == target["id"] for relationship in existing):
        return
    times: dict[str, Any] = {}
    if with_activity:
        times = {
            "start_time": dates.get("first_seen"),
            "stop_time": dates.get("last_seen"),
        }
    store.add(
        Relationship(
            relationship_type=relationship_type,
            source_ref=source["id"],
            target_ref=target["id"],
            created=dates["created"],
            modified=dates["modified"],
            **{key: value for key, value in times.items() if value is not None},
        )
    )


class _LocationsStep(BundleTransformer):
    """Regions and countries from CrowdStrike entities (utils:1063)."""

    source: ClassVar[str]
    relationship_type: ClassVar[str]
    with_activity: ClassVar[bool]

    def convert(self, bundle: Bundle) -> Bundle:
        store = _store(bundle)
        intrusion_set = _main_object(store)
        for entity in intrusion_set.get(self.source) or []:
            slug, value = entity.get("slug"), entity.get("value")
            if slug is None or value is None or slug == "unknown":
                continue
            location = _find_or_add_location(store, slug, value, intrusion_set)
            _link(
                store, self.relationship_type, intrusion_set, location, intrusion_set, self.with_activity
            )
        return _bundle(store)


def _find_or_add_location(store: MemoryStore, slug: str, value: str, intrusion_set: Any) -> Any:
    """The location of a region (slug longer than 2) or a country (utils:669,
    688): the one the store holds already, else a new one."""
    if len(slug) > 2:
        region = _vocabulary_value(REGION, slug, value) or slug
        properties: dict[str, Any] = {"name": value, "region": region}
    else:
        code = slug.upper()
        properties = {
            "name": value,
            "country": code,
            "extensions": {ALIASES.id: AliasesExtension(aliases=[code])},
        }
    key = "region" if "region" in properties else "country"
    found = store.query(
        [
            Filter("type", "=", "location"),
            Filter("name", "=", value),
            Filter(key, "=", properties[key]),
        ]
    )
    if found:
        return found[0]
    location = Location(
        created=intrusion_set["created"], modified=intrusion_set["modified"], **properties
    )
    if key == "country":
        store.add(bundle_header([ALIASES]))
    store.add(location)
    return location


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
        store = _store(bundle)
        intrusion_set = _main_object(store)
        for name in dict.fromkeys(intrusion_set.get(TARGET_INDUSTRIES) or []):
            sector = _vocabulary_value(INDUSTRY_SECTOR, name)
            identity = Identity(
                name=name,
                identity_class="class",
                sectors=[sector] if sector else None,
                created=intrusion_set["created"],
                modified=intrusion_set["modified"],
            )
            store.add(identity)
            _link(store, "targets", intrusion_set, identity, intrusion_set, True)
        return _bundle(store)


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
        store = _store(bundle)
        intrusion_set = _main_object(store)
        for technique_id in technique_ids(intrusion_set.get(TTP_IDS) or []):
            attack_pattern = AttackPattern(
                name=technique_id,
                external_references=[
                    ExternalReference(source_name="mitre-attack", external_id=technique_id)
                ],
                created=intrusion_set["created"],
                modified=intrusion_set["modified"],
            )
            store.add(attack_pattern)
            _link(store, "uses", intrusion_set, attack_pattern, intrusion_set, True)
        return _bundle(store)


class AddMalware(BundleTransformer):
    """Malware families: the intrusion set ``uses`` them, developed ones are
    ``authored-by`` it (importer.py:216, builder.py:393). The connector logs
    and goes on when this fails: nice to have."""

    criticality = Criticality.NICE_TO_HAVE

    def convert(self, bundle: Bundle) -> Bundle:
        store = _store(bundle)
        intrusion_set = _main_object(store)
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
        store.add(list(malware.values()))
        for family in uses:
            _link(store, "uses", intrusion_set, malware[family], intrusion_set, True)
        for family in develops:
            _link(store, "authored-by", malware[family], intrusion_set, intrusion_set)
        return _bundle(store)
