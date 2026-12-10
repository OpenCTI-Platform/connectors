"""Intrusion set ``targets`` sectors over its activity (builder.py:236)."""

from shared.transformer import StixObjects
from stix2.v21 import Identity, Relationship

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import ActorLink


class LinkSectorsToIntrusionSet(ActorLink):
    """``targets`` relationships towards the sectors."""

    def transform(self, item: CrowdStrikeActor, objects: StixObjects) -> list[Relationship]:
        relationships = []
        for name in self.industries(item):
            sector = objects.get(Identity, name)
            if sector is not None:
                relationships.append(
                    self.relationship("targets", objects.main, sector, objects.main, True)
                )
        return relationships
