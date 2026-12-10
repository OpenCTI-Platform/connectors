"""Helpers shared by the actor's object transformers and link rules.

Every object built from an actor takes the actor record's ``created`` and
``modified`` (actor/builder.py:325 build). Relationships take them from the
intrusion set, which carries them, and those over the actor's activity take
its ``first_seen`` and ``last_seen`` as ``start_time`` and ``stop_time``
(utils:716).
"""

import re
from collections.abc import Iterable
from datetime import datetime
from typing import Any

from shared.transformer import LinkTransformer
from stix2.v21 import IntrusionSet, Relationship
from stix2.v21.base import _STIXBase21

from crowdstrike_actor.models import CrowdStrikeActor, ThreatFamily


class ActorObjects:
    """Helpers of the objects built from an actor."""

    def record_dates(self, actor: CrowdStrikeActor) -> dict[str, datetime]:
        """``created`` and ``modified`` of every object built from the actor."""
        modified = actor.last_modified_date
        created = actor.created_date or modified
        return {"created": min(created, modified), "modified": modified}

    def vocabulary_value(self, vocabulary: Iterable[str], *candidates: str | None) -> str | None:
        """The first candidate that, lowercased and hyphenated, is in the vocabulary."""
        allowed = set(vocabulary)
        for candidate in candidates:
            if candidate:
                value = re.sub(r"[^a-z0-9]+", "-", candidate.lower()).strip("-")
                if value in allowed:
                    return value
        return None

    def location_slugs(self, actor: CrowdStrikeActor, field: str) -> list[tuple[str, str]]:
        """``(slug, value)`` of the known locations of ``field``, once each (utils:1063).

        The slug is the native key of a location: entries without slug or value,
        and the ``unknown`` slug, are skipped.
        """
        places: dict[str, str] = {}
        for entity in getattr(actor, field):
            if entity.slug is None or entity.value is None or entity.slug == "unknown":
                continue
            places.setdefault(entity.slug, entity.value)
        return list(places.items())

    def industries(self, actor: CrowdStrikeActor) -> list[str]:
        """Names of the targeted industries, once each: the native key of a sector."""
        return list(dict.fromkeys(e.value for e in actor.target_industries if e.value))

    def technique_ids(self, actor: CrowdStrikeActor) -> list[str]:
        """ATT&CK technique ids of ``<actor>_<tactic>_<technique>`` entries (importer.py:303),
        once each: the native key of an attack pattern."""
        techniques: dict[str, None] = {}
        for ttp_id in actor.ttp_ids:
            parts = ttp_id.split("_")
            if len(parts) >= 3 and parts[2].startswith("T"):
                techniques[parts[2]] = None
        return list(techniques)

    def families(self, threats: Iterable[ThreatFamily]) -> list[str]:
        """Malware family names of ``threats``, once each: the native key of a malware."""
        return list(dict.fromkeys(t.family_name for t in threats if t.family_name))


class ActorLink(ActorObjects, LinkTransformer[CrowdStrikeActor]):
    """A link rule between the intrusion set and the objects of one type."""

    def relationship(
        self,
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
