"""Resolved actors of the indicator -> intrusion sets (related_actors/builder.py:133)."""

from datetime import datetime, timedelta
from typing import Any

from shared.transformer import StixObjectCreator
from stix2.v21 import ExternalReference, IntrusionSet

from crowdstrike_indicator.models import CrowdStrikeIndicator, RelatedActor, SlugValue
from crowdstrike_indicator.transform.base import observable_kind, record_dates


class IntrusionSetsCreator(StixObjectCreator[CrowdStrikeIndicator, IntrusionSet]):
    """One intrusion set per resolved actor, built once per name. An actor
    without name raises, as in the connector (builder.py:153): compulsory."""

    # Source name of the external reference: the connector uses the name of its
    # author, the "CrowdStrike" organization (importer.py:74, connector.py:291).
    SOURCE_NAME = "CrowdStrike"

    def transform(self, item: CrowdStrikeIndicator) -> list[IntrusionSet]:
        if observable_kind(item) is None:
            return []
        built: dict[str, IntrusionSet] = {}
        for actor in item.resolved_actors:
            if not actor.name:
                raise ValueError(f"Resolved actor {actor.id} has no name")
            if actor.name not in built:
                built[actor.name] = self.intrusion_set(actor, item)
        return list(built.values())

    def intrusion_set(self, actor: RelatedActor, item: CrowdStrikeIndicator) -> IntrusionSet:
        name = str(actor.name)
        first_seen, last_seen = self.activity_dates(actor)
        motivations = self.values(actor.motivations)
        return IntrusionSet(
            name=name,
            **record_dates(item),
            description=actor.description or actor.short_description or None,
            aliases=self.aliases(name, actor) or None,
            first_seen=first_seen,
            last_seen=last_seen,
            goals=self.values(actor.objectives) or None,
            primary_motivation=motivations[0] if motivations else None,
            secondary_motivations=motivations[1:] or None,
            labels=self.labels(actor) or None,
            external_references=self.external_references(actor),
        )

    def activity_dates(self, actor: RelatedActor) -> tuple[datetime | None, datetime | None]:
        """First and last seen, the one known standing for both; equal dates
        get 1 s apart, reversed ones swap (builder.py:158-180, utils:291)."""
        first_seen = actor.first_activity_date or actor.last_activity_date
        last_seen = actor.last_activity_date or actor.first_activity_date
        if first_seen is not None and last_seen is not None:
            if first_seen == last_seen:
                last_seen = last_seen + timedelta(seconds=1)
            elif first_seen > last_seen:
                first_seen, last_seen = last_seen, first_seen
        return first_seen, last_seen

    def values(self, entities: list[SlugValue]) -> list[str]:
        """``value`` (else ``slug``) of each entity, stripped, empty ones left
        out: motivations as is (builder.py:188), objectives as goals (builder.py:229)."""
        values = (str(entity.value or entity.slug or "").strip() for entity in entities)
        return [value for value in values if value]

    def aliases(self, name: str, actor: RelatedActor) -> list[str]:
        """``aliases`` (else ``known_as``) split on commas, then the name without
        spaces, once each, minus the name (builder.py:80-125)."""
        raw: Any = actor.aliases or actor.known_as or []
        aliases: list[str] = []
        if isinstance(raw, str):
            aliases = [alias.strip() for alias in raw.split(",")]
        else:
            for entry in raw:
                if isinstance(entry, dict):
                    entry = entry.get("value") or entry.get("name") or entry.get("slug") or ""
                aliases.append(str(entry).strip() if isinstance(entry, str) else "")
        compact = name.replace(" ", "")
        if compact not in aliases:
            aliases.append(compact)
        unique = dict.fromkeys(alias for alias in aliases if alias and alias != name)
        return list(unique)

    def labels(self, actor: RelatedActor) -> list[str]:
        """Raw motivation values and the actor type, once each (utils:437)."""
        candidates = self.values(actor.motivations)
        if actor.actor_type and actor.actor_type.strip():
            candidates.append(actor.actor_type.strip())
        return list(dict.fromkeys(candidates))

    def external_references(self, actor: RelatedActor) -> list[ExternalReference] | None:
        """The actor's CrowdStrike page, when it has an id and a url (builder.py:244)."""
        if not actor.id or not actor.url:
            return None
        return [
            ExternalReference(source_name=self.SOURCE_NAME, external_id=str(actor.id), url=actor.url)
        ]
