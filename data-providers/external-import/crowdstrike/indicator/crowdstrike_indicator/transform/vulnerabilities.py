"""Vulnerabilities of ``vulnerabilities`` (builder.py:282)."""

from shared.transformer import StixObjectCreator
from stix2.v21 import Vulnerability

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import observable_kind, record_dates, vulnerability_names


class VulnerabilitiesCreator(StixObjectCreator[CrowdStrikeIndicator, Vulnerability]):
    """One vulnerability per name (a CVE id), built once."""

    def transform(self, item: CrowdStrikeIndicator) -> list[Vulnerability]:
        if observable_kind(item) is None:
            return []
        return [Vulnerability(name=name, **record_dates(item)) for name in vulnerability_names(item)]
