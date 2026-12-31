"""STIX 2.1 transform of a CrowdStrike indicator: the indicator, its observable
and what it points at.

The mapping is learnt from the connector
(``external-import/crowdstrike/src/crowdstrike_feeds_connector/indicator/``
``importer.py`` and ``builder.py``, ``related_actors/builder.py``, and the
helpers of ``crowdstrike_feeds_services/utils/``). The author, markings,
confidence, score and OpenCTI ids are left to the connector.

One file per part: one object creator per STIX type (``indicator``,
``observable``, ``intrusion_sets``, ``malware``, ``vulnerabilities``,
``sectors``, ``mitre_attack_patterns``), and one link function per type linked to the indicator
(``link_*_to_indicator``), called by the provider's ``add_relationships``.
They share plain functions through ``base``.
"""

from crowdstrike_indicator.transform.indicator import IndicatorCreator
from crowdstrike_indicator.transform.intrusion_sets import IntrusionSetsCreator
from crowdstrike_indicator.transform.link_attack_patterns_to_indicator import (
    link_attack_patterns_to_indicator,
)
from crowdstrike_indicator.transform.link_intrusion_sets_to_indicator import (
    link_intrusion_sets_to_indicator,
)
from crowdstrike_indicator.transform.link_malware_to_indicator import link_malware_to_indicator
from crowdstrike_indicator.transform.link_observable_to_indicator import (
    link_observable_to_indicator,
)
from crowdstrike_indicator.transform.link_vulnerabilities_to_indicator import (
    link_vulnerabilities_to_indicator,
)
from crowdstrike_indicator.transform.malware import MalwareCreator
from crowdstrike_indicator.transform.mitre_attack_patterns import MitreAttackCreator
from crowdstrike_indicator.transform.observable import ObservableCreator
from crowdstrike_indicator.transform.sectors import SectorsCreator
from crowdstrike_indicator.transform.vulnerabilities import VulnerabilitiesCreator

__all__ = [
    "IndicatorCreator",
    "IntrusionSetsCreator",
    "MalwareCreator",
    "MitreAttackCreator",
    "ObservableCreator",
    "SectorsCreator",
    "VulnerabilitiesCreator",
    "link_attack_patterns_to_indicator",
    "link_intrusion_sets_to_indicator",
    "link_malware_to_indicator",
    "link_observable_to_indicator",
    "link_vulnerabilities_to_indicator",
]
