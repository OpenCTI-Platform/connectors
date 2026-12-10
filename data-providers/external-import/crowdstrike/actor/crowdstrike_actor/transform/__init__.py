"""STIX 2.1 transform of a CrowdStrike actor: an intrusion set and its context.

The mapping is learnt from the connector
(``external-import/crowdstrike/src/crowdstrike_feeds_connector/actor/``
``importer.py`` and ``builder.py``, and the helpers of
``crowdstrike_feeds_services/utils/__init__.py``). The author, markings,
confidence and OpenCTI ids are left to the connector.

One file per part: ``intrusion_set`` (main object), one object transformer per
other STIX type (``locations``, ``sectors``, ``attack_patterns``,
``malware``), and one link rule per type linked to the intrusion set
(``link_*_to_intrusion_set``). They share plain methods through
``base.ActorObjects`` and ``base.ActorLink``.
"""

from shared.transformer import Transform

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.attack_patterns import AttackPatternsTransformer
from crowdstrike_actor.transform.intrusion_set import IntrusionSetTransformer
from crowdstrike_actor.transform.link_attack_patterns_to_intrusion_set import (
    LinkAttackPatternsToIntrusionSet,
)
from crowdstrike_actor.transform.link_locations_to_intrusion_set import LinkLocationsToIntrusionSet
from crowdstrike_actor.transform.link_malware_to_intrusion_set import LinkMalwareToIntrusionSet
from crowdstrike_actor.transform.link_sectors_to_intrusion_set import LinkSectorsToIntrusionSet
from crowdstrike_actor.transform.locations import LocationsTransformer
from crowdstrike_actor.transform.malware import MalwareTransformer
from crowdstrike_actor.transform.sectors import SectorsTransformer


def actor_transform() -> Transform[CrowdStrikeActor]:
    """The transform of an actor: the intrusion set, its context, their links."""
    return Transform(
        IntrusionSetTransformer(),
        [
            LocationsTransformer(),
            SectorsTransformer(),
            AttackPatternsTransformer(),
            MalwareTransformer(),
        ],
        [
            LinkLocationsToIntrusionSet(),
            LinkSectorsToIntrusionSet(),
            LinkAttackPatternsToIntrusionSet(),
            LinkMalwareToIntrusionSet(),
        ],
    )


__all__ = [
    "AttackPatternsTransformer",
    "IntrusionSetTransformer",
    "LinkAttackPatternsToIntrusionSet",
    "LinkLocationsToIntrusionSet",
    "LinkMalwareToIntrusionSet",
    "LinkSectorsToIntrusionSet",
    "LocationsTransformer",
    "MalwareTransformer",
    "SectorsTransformer",
    "actor_transform",
]
