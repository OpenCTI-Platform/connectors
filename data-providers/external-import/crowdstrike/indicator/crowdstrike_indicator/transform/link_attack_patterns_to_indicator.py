"""Indicator ``indicates`` the attack patterns of its ATT&CK labels (builder.py:583)."""

from stix2 import Bundle, MemoryStore
from stix2.v21 import AttackPattern, Relationship

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import (
    attack_pattern_values,
    indicator_of,
    objects_of_type,
    relationship,
)
from crowdstrike_indicator.transform.mitre_attack import mitre_attack_index


def link_attack_patterns_to_indicator(
    indicator: CrowdStrikeIndicator, bundle: Bundle, store: MemoryStore
) -> list[Relationship]:
    """``indicates`` from the indicator to each attack pattern of the bundle that its
    ATT&CK labels resolve to in ``store``, the way the creator resolves them."""
    stix_indicator = indicator_of(bundle)
    if stix_indicator is None:
        return []
    in_bundle = {obj["id"] for obj in objects_of_type(bundle, "attack-pattern")}
    index = mitre_attack_index(store)
    targets: dict[str, AttackPattern] = {}
    for value in attack_pattern_values(indicator):
        pattern = index.find(value)
        if pattern is not None and pattern["id"] in in_bundle:
            targets.setdefault(pattern["id"], pattern)
    return [relationship("indicates", stix_indicator, pattern, indicator) for pattern in targets.values()]
