"""STIX 2.1 transform of a CrowdStrike actor: an intrusion set and its context.

The mapping is learnt from the connector
(``external-import/crowdstrike/src/crowdstrike_feeds_connector/actor/``
``importer.py`` and ``builder.py``, and the helpers of
``crowdstrike_feeds_services/utils/__init__.py``). The author, markings,
confidence and OpenCTI ids are left to the connector.

One file per part: one object creator per STIX type (``intrusion_set``,
``locations``, ``sectors``, ``attack_patterns``, ``malware``), and one link
function per type linked to the intrusion set (``link_*_to_intrusion_set``),
called by the provider's ``add_relationships``. They share plain functions
through ``base``.
"""

from crowdstrike_actor.transform.attack_patterns import AttackPatternsCreator
from crowdstrike_actor.transform.intrusion_set import IntrusionSetCreator
from crowdstrike_actor.transform.link_attack_patterns_to_intrusion_set import (
    link_attack_patterns_to_intrusion_set,
)
from crowdstrike_actor.transform.link_locations_to_intrusion_set import (
    link_locations_to_intrusion_set,
)
from crowdstrike_actor.transform.link_malware_to_intrusion_set import (
    link_malware_to_intrusion_set,
)
from crowdstrike_actor.transform.link_sectors_to_intrusion_set import (
    link_sectors_to_intrusion_set,
)
from crowdstrike_actor.transform.locations import LocationsCreator
from crowdstrike_actor.transform.malware import MalwareCreator
from crowdstrike_actor.transform.sectors import SectorsCreator

__all__ = [
    "AttackPatternsCreator",
    "IntrusionSetCreator",
    "LocationsCreator",
    "MalwareCreator",
    "SectorsCreator",
    "link_attack_patterns_to_intrusion_set",
    "link_locations_to_intrusion_set",
    "link_malware_to_intrusion_set",
    "link_sectors_to_intrusion_set",
]
