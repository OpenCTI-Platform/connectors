"""STIX 2.1 transform of a CrowdStrike actor: an intrusion set and its context.

The mapping is learnt from the connector
(``external-import/crowdstrike/src/crowdstrike_feeds_connector/actor/``
``importer.py`` and ``builder.py``, and the helpers of
``crowdstrike_feeds_services/utils/__init__.py``). The author, markings,
confidence and OpenCTI ids are left to the connector.

One file per step: ``intrusion_set`` (initial), then the bundle steps, which
share their helpers through ``base.IntrusionSetStep`` (and
``locations.LocationsStep`` for the two location steps).
"""

from crowdstrike_actor.transform.attack_patterns import AddAttackPatterns
from crowdstrike_actor.transform.intrusion_set import IntrusionSetTransformer
from crowdstrike_actor.transform.malware import AddMalware
from crowdstrike_actor.transform.origin_locations import AddOriginLocations
from crowdstrike_actor.transform.targeted_locations import AddTargetedLocations
from crowdstrike_actor.transform.targeted_sectors import AddTargetedSectors

__all__ = [
    "AddAttackPatterns",
    "AddMalware",
    "AddOriginLocations",
    "AddTargetedLocations",
    "AddTargetedSectors",
    "IntrusionSetTransformer",
]
