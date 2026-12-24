"""Targeted industries -> sectors, class identities (builder.py:236)."""

from shared.transformer import StixObjectCreator
from stix2.v21 import Identity
from stix2.v21.vocab import INDUSTRY_SECTOR

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import industries, record_dates, vocabulary_value


class SectorsCreator(StixObjectCreator[CrowdStrikeActor, Identity]):
    """The sectors the actor targets, named by the industry name."""

    def transform(self, item: CrowdStrikeActor) -> list[Identity]:
        sectors = []
        for name in industries(item):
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
