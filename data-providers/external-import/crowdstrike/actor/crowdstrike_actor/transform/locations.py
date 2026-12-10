"""Origins and targeted countries -> locations (builder.py:213, 222; utils:1063)."""

from typing import Any

from shared.stix_extensions import ALIASES, AliasesExtension
from shared.transformer import ObjectTransformer
from stix2.v21 import Location
from stix2.v21.vocab import REGION

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import ActorObjects


class LocationsTransformer(ActorObjects, ObjectTransformer[CrowdStrikeActor, Location]):
    """Every location of the actor, origin or target, built once, keyed by its
    CrowdStrike slug."""

    stix_type = Location

    def transform(self, item: CrowdStrikeActor) -> dict[str, Location]:
        locations: dict[str, Location] = {}
        for field in ("origins", "target_countries"):
            for slug, value in self.location_slugs(item, field):
                if slug not in locations:
                    locations[slug] = Location(**self.record_dates(item), **self._place(slug, value))
        return locations

    def _place(self, slug: str, value: str) -> dict[str, Any]:
        """A region when the slug is longer than 2 (utils:669), else a country
        (utils:688) with its code as alias."""
        if len(slug) > 2:
            return {"name": value, "region": self.vocabulary_value(REGION, slug, value) or slug}
        code = slug.upper()
        return {
            "name": value,
            "country": code,
            "extensions": {ALIASES.id: AliasesExtension(aliases=[code])},
        }
