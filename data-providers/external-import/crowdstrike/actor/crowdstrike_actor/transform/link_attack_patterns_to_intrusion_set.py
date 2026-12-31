"""Intrusion set ``uses`` attack patterns over its activity (importer.py:278)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import (
    intrusion_set_of,
    objects_of_type,
    relationship,
    technique_ids,
)


def link_attack_patterns_to_intrusion_set(
    actor: CrowdStrikeActor, bundle: Bundle
) -> list[Relationship]:
    """``uses`` relationships towards the attack patterns named by the actor's
    technique ids."""
    intrusion_set = intrusion_set_of(bundle)
    if intrusion_set is None:
        return []
    patterns = {obj["name"]: obj for obj in objects_of_type(bundle, "attack-pattern")}
    return [
        relationship("uses", intrusion_set, patterns[technique_id], intrusion_set, True)
        for technique_id in technique_ids(actor)
        if technique_id in patterns
    ]
