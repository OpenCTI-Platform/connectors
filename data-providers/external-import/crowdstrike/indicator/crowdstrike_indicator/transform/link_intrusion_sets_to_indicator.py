"""Indicator ``indicates`` the intrusion sets of its resolved actors (builder.py:582)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import (
    actor_names,
    indicator_of,
    objects_of_type,
    relationship,
)


def link_intrusion_sets_to_indicator(
    indicator: CrowdStrikeIndicator, bundle: Bundle
) -> list[Relationship]:
    """``indicates`` from the indicator to each intrusion set named after a
    resolved actor."""
    stix_indicator = indicator_of(bundle)
    if stix_indicator is None:
        return []
    intrusion_sets = {obj["name"]: obj for obj in objects_of_type(bundle, "intrusion-set")}
    return [
        relationship("indicates", stix_indicator, intrusion_sets[name], indicator)
        for name in actor_names(indicator)
        if name in intrusion_sets
    ]
