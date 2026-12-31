"""Attack patterns of the ``Mitre ATTCK/<tactic>/<technique>`` labels (builder.py:205).

The connector rebuilds a minimal pattern from the technique's name and id; here the
pattern is MITRE's own object, taken from the shared MITRE ATT&CK store."""

from shared.memory_store_creator import MemoryStoreStixObjectCreator
from shared.transformer import Criticality
from stix2.v21 import AttackPattern

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import attack_pattern_values, observable_kind
from crowdstrike_indicator.transform.mitre_attack import mitre_attack_index


class MitreAttackCreator(MemoryStoreStixObjectCreator[CrowdStrikeIndicator, AttackPattern]):
    """The attack pattern of each ATT&CK label, once each. A technique the store does
    not hold, or only as a revoked pattern, builds nothing, and the store is not read
    when the indicator has no ATT&CK label. Nice-to-have: a failure is logged."""

    criticality = Criticality.NICE_TO_HAVE

    def transform(self, item: CrowdStrikeIndicator) -> list[AttackPattern]:
        values = attack_pattern_values(item)
        if observable_kind(item) is None or not values:
            return []
        index = mitre_attack_index(self._store)
        patterns: dict[str, AttackPattern] = {}
        for value in values:
            pattern = index.find(value)
            if pattern is not None:
                patterns.setdefault(pattern["id"], pattern)
        return list(patterns.values())
