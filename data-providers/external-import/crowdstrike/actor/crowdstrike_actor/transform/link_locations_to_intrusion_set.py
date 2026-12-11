"""Intrusion set -> locations: ``originates-from`` its origins (builder.py:213),
``targets`` its targeted countries over its activity (builder.py:222)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import (
    intrusion_set_of,
    location_key,
    location_slugs,
    objects_of_type,
    relationship,
)


def link_locations_to_intrusion_set(actor: CrowdStrikeActor, bundle: Bundle) -> list[Relationship]:
    """``originates-from`` and ``targets`` relationships towards the locations,
    found by the country code or region the creator derives from the slug."""
    intrusion_set = intrusion_set_of(bundle)
    if intrusion_set is None:
        return []
    locations = objects_of_type(bundle, "location")
    relationships = []
    for field, relationship_type, with_activity in (
        ("origins", "originates-from", False),
        ("target_countries", "targets", True),
    ):
        for slug, value in location_slugs(actor, field):
            kind, key = location_key(slug, value)
            for location in locations:
                if location.get(kind) == key:
                    relationships.append(
                        relationship(
                            relationship_type, intrusion_set, location, intrusion_set, with_activity
                        )
                    )
    return relationships
