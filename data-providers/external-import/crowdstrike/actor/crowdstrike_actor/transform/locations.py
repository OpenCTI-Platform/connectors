"""Origins and targeted countries -> locations (builder.py:213, 222; utils:1063)."""

from typing import Any

from shared.stix_extensions import ALIASES, AliasesExtension
from shared.transformer import StixObjectCreator
from stix2.v21 import Location

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import location_key, location_slugs, record_dates


class LocationsCreator(StixObjectCreator[CrowdStrikeActor, Location]):
    """Every location of the actor, origin or target, built once per slug."""

    def transform(self, item: CrowdStrikeActor) -> list[Location]:
        locations: dict[str, Location] = {}
        for field in ("origins", "target_countries"):
            for slug, value in location_slugs(item, field):
                if slug not in locations:
                    locations[slug] = Location(**record_dates(item), **self._place(slug, value))
        return list(locations.values())

    def _place(self, slug: str, value: str) -> dict[str, Any]:
        """A region or a country (with its code as alias), see ``location_key``."""
        kind, key = location_key(slug, value)
        place: dict[str, Any] = {"name": value, kind: key}
        if kind == "country":
            place["extensions"] = {ALIASES.id: AliasesExtension(aliases=[key])}
        return place
