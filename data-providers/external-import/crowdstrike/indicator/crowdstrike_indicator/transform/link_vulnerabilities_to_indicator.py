"""Indicator ``related-to`` the vulnerabilities of ``vulnerabilities`` (the
connector's ``indicates``, builder.py:582; STIX 2.1 does not suggest
``indicates`` towards a vulnerability)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import (
    indicator_of,
    objects_of_type,
    relationship,
    vulnerability_names,
)


def link_vulnerabilities_to_indicator(
    indicator: CrowdStrikeIndicator, bundle: Bundle
) -> list[Relationship]:
    """``related-to`` from the indicator to each vulnerability it names."""
    stix_indicator = indicator_of(bundle)
    if stix_indicator is None:
        return []
    vulnerabilities = {obj["name"]: obj for obj in objects_of_type(bundle, "vulnerability")}
    return [
        relationship("related-to", stix_indicator, vulnerabilities[name], indicator)
        for name in vulnerability_names(indicator)
        if name in vulnerabilities
    ]
