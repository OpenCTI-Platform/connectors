"""Intrusion set ``uses`` attack patterns over its activity (importer.py:278)."""

from shared.transformer import StixObjects
from stix2.v21 import AttackPattern, Relationship

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import ActorLink


class LinkAttackPatternsToIntrusionSet(ActorLink):
    """``uses`` relationships towards the attack patterns."""

    def transform(self, item: CrowdStrikeActor, objects: StixObjects) -> list[Relationship]:
        relationships = []
        for technique_id in self.technique_ids(item):
            attack_pattern = objects.get(AttackPattern, technique_id)
            if attack_pattern is not None:
                relationships.append(
                    self.relationship("uses", objects.main, attack_pattern, objects.main, True)
                )
        return relationships
