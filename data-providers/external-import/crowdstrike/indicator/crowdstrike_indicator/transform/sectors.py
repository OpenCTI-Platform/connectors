"""Targeted sectors of ``targets`` (builder.py:256, utils:610)."""

from shared.transformer import StixObjectCreator
from stix2.v21 import Identity
from stix2.v21.vocab import INDUSTRY_SECTOR

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import (
    observable_kind,
    record_dates,
    sector_names,
    vocabulary_value,
)


class SectorsCreator(StixObjectCreator[CrowdStrikeIndicator, Identity]):
    """One sector (an identity of class ``class``) per target, built once, with
    its ``industry-sector-ov`` value when the name matches one. The connector
    links them to nothing: they only join the indicator's bundle."""

    def transform(self, item: CrowdStrikeIndicator) -> list[Identity]:
        if observable_kind(item) is None:
            return []
        sectors = []
        for name in sector_names(item):
            sector = vocabulary_value(INDUSTRY_SECTOR, name)
            sectors.append(
                Identity(
                    name=name,
                    identity_class="class",
                    sectors=[sector] if sector else None,
                    **record_dates(item),
                )
            )
        return sectors
