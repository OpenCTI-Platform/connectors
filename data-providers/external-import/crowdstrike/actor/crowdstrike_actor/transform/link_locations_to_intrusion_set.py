"""Intrusion set -> locations: ``originates-from`` its origins (builder.py:213),
``targets`` its targeted countries over its activity (builder.py:222)."""

from shared.transformer import StixObjects
from stix2.v21 import Location, Relationship

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import ActorLink


class LinkLocationsToIntrusionSet(ActorLink):
    """``originates-from`` and ``targets`` relationships towards the locations."""

    def transform(self, item: CrowdStrikeActor, objects: StixObjects) -> list[Relationship]:
        relationships = []
        for field, relationship_type, with_activity in (
            ("origins", "originates-from", False),
            ("target_countries", "targets", True),
        ):
            for slug, _ in self.location_slugs(item, field):
                location = objects.get(Location, slug)
                if location is not None:
                    relationships.append(
                        self.relationship(
                            relationship_type, objects.main, location, objects.main, with_activity
                        )
                    )
        return relationships
