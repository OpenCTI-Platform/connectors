"""Helpers shared by the actor's object creators and link functions.

Every object built from an actor takes the actor record's ``created`` and
``modified`` (actor/builder.py:325 build). Relationships take them from the
intrusion set, which carries them, and those over the actor's activity take
its ``first_seen`` and ``last_seen`` as ``start_time`` and ``stop_time``
(utils:716).

The link functions find the objects they link in the bundle by STIX type and
properties: they re-derive the values the creators set from the native
values, through the helpers below that both sides call.
"""

import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from stix2 import Bundle
from stix2.v21 import IntrusionSet, Relationship
from stix2.v21.base import _STIXBase21
from stix2.v21.vocab import REGION

from crowdstrike_actor.models import CrowdStrikeActor, ThreatFamily


def record_dates(actor: CrowdStrikeActor) -> dict[str, datetime]:
    """``created`` and ``modified`` of every object built from the actor."""
    modified = actor.last_modified_date
    created = actor.created_date or modified
    return {"created": min(created, modified), "modified": modified}


def vocabulary_value(vocabulary: Iterable[str], *candidates: str | None) -> str | None:
    """The first candidate that, lowercased and hyphenated, is in the vocabulary."""
    allowed = set(vocabulary)
    for candidate in candidates:
        if candidate:
            value = re.sub(r"[^a-z0-9]+", "-", candidate.lower()).strip("-")
            if value in allowed:
                return value
    return None


def location_slugs(actor: CrowdStrikeActor, field: str) -> list[tuple[str, str]]:
    """``(slug, value)`` of the known locations of ``field``, once each (utils:1063).

    Entries without slug or value, and the ``unknown`` slug, are skipped.
    """
    places: dict[str, str] = {}
    for entity in getattr(actor, field):
        if entity.slug is None or entity.value is None or entity.slug == "unknown":
            continue
        places.setdefault(entity.slug, entity.value)
    return list(places.items())


def location_key(slug: str, value: str) -> tuple[str, str]:
    """Property and value that identify a location in the bundle: a region when
    the slug is longer than 2 (utils:669), else the upper-case country code
    (utils:688)."""
    if len(slug) > 2:
        return "region", vocabulary_value(REGION, slug, value) or slug
    return "country", slug.upper()


def industries(actor: CrowdStrikeActor) -> list[str]:
    """Names of the targeted industries, once each."""
    return list(dict.fromkeys(e.value for e in actor.target_industries if e.value))


def technique_ids(actor: CrowdStrikeActor) -> list[str]:
    """ATT&CK technique ids of ``<actor>_<tactic>_<technique>`` entries (importer.py:303),
    once each."""
    techniques: dict[str, None] = {}
    for ttp_id in actor.ttp_ids:
        parts = ttp_id.split("_")
        if len(parts) >= 3 and parts[2].startswith("T"):
            techniques[parts[2]] = None
    return list(techniques)


def families(threats: Iterable[ThreatFamily]) -> list[str]:
    """Malware family names of ``threats``, once each."""
    return list(dict.fromkeys(t.family_name for t in threats if t.family_name))


def objects_of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    """The objects of ``bundle`` of a STIX type (an empty bundle has no ``objects``)."""
    return [obj for obj in bundle.get("objects", []) if obj["type"] == stix_type]


def intrusion_set_of(bundle: Bundle) -> IntrusionSet | None:
    """The intrusion set of the actor, when the bundle holds it."""
    found = objects_of_type(bundle, "intrusion-set")
    return found[0] if found else None


def relationship(
    relationship_type: str,
    source: _STIXBase21,
    target: _STIXBase21,
    intrusion_set: IntrusionSet,
    with_activity: bool = False,
) -> Relationship:
    """A relationship dated like ``intrusion_set`` (utils:716)."""
    times: dict[str, Any] = {}
    if with_activity:
        times = {
            "start_time": intrusion_set.get("first_seen"),
            "stop_time": intrusion_set.get("last_seen"),
        }
    return Relationship(
        relationship_type=relationship_type,
        source_ref=source["id"],
        target_ref=target["id"],
        created=intrusion_set["created"],
        modified=intrusion_set["modified"],
        **{key: value for key, value in times.items() if value is not None},
    )
