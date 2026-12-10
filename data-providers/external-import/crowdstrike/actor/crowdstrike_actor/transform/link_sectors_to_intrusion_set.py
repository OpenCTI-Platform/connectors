"""Intrusion set ``targets`` sectors over its activity (builder.py:236)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import (
    industries,
    intrusion_set_of,
    objects_of_type,
    relationship,
)


def link_sectors_to_intrusion_set(actor: CrowdStrikeActor, bundle: Bundle) -> list[Relationship]:
    """``targets`` relationships towards the sectors (identities of class
    ``class``) named by the actor's industries."""
    intrusion_set = intrusion_set_of(bundle)
    if intrusion_set is None:
        return []
    sectors = {
        obj["name"]: obj
        for obj in objects_of_type(bundle, "identity")
        if obj.get("identity_class") == "class"
    }
    return [
        relationship("targets", intrusion_set, sectors[name], intrusion_set, True)
        for name in industries(actor)
        if name in sectors
    ]
