"""STIX 2.1 transform of a CrowdStrike actor: an intrusion set and its context.

The mapping is learnt from the connector
(``external-import/crowdstrike/src/crowdstrike_feeds_connector/actor/``
``importer.py`` and ``builder.py``, and the helpers of
``crowdstrike_feeds_services/utils/__init__.py``). The author, markings,
confidence and OpenCTI ids are left to the connector.
"""

from crowdstrike_actor.transform.initial import IntrusionSetTransformer
from crowdstrike_actor.transform.steps import (
    AddAttackPatterns,
    AddMalware,
    AddOriginLocations,
    AddTargetedLocations,
    AddTargetedSectors,
)

__all__ = [
    "AddAttackPatterns",
    "AddMalware",
    "AddOriginLocations",
    "AddTargetedLocations",
    "AddTargetedSectors",
    "IntrusionSetTransformer",
]
