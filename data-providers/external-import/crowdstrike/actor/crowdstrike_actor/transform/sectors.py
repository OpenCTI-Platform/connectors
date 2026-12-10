"""Targeted industries -> sectors, class identities (builder.py:236)."""

from shared.transformer import ObjectTransformer
from stix2.v21 import Identity
from stix2.v21.vocab import INDUSTRY_SECTOR

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import ActorObjects


class SectorsTransformer(ActorObjects, ObjectTransformer[CrowdStrikeActor, Identity]):
    """The sectors the actor targets, keyed by the industry name."""

    stix_type = Identity

    def transform(self, item: CrowdStrikeActor) -> dict[str, Identity]:
        sectors: dict[str, Identity] = {}
        for name in self.industries(item):
            sector = self.vocabulary_value(INDUSTRY_SECTOR, name)
            sectors[name] = Identity(
                name=name,
                identity_class="class",
                sectors=[sector] if sector else None,
                **self.record_dates(item),
            )
        return sectors
