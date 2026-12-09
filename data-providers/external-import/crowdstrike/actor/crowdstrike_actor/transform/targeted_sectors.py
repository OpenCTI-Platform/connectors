"""``target_industries`` -> sectors the intrusion set ``targets`` (builder.py:236)."""

from typing import Any

from stix2 import MemoryStore
from stix2.v21 import Identity
from stix2.v21.vocab import INDUSTRY_SECTOR

from crowdstrike_actor.transform.base import IntrusionSetStep
from crowdstrike_actor.transform.intrusion_set import TARGET_INDUSTRIES


class AddTargetedSectors(IntrusionSetStep):
    """Sectors (class identities) the intrusion set targets."""

    def add_context(self, store: MemoryStore, intrusion_set: Any) -> None:
        for name in dict.fromkeys(intrusion_set.get(TARGET_INDUSTRIES) or []):
            sector = self._vocabulary_value(INDUSTRY_SECTOR, name)
            identity = Identity(
                name=name,
                identity_class="class",
                sectors=[sector] if sector else None,
                **self._dates(intrusion_set),
            )
            store.add(identity)
            self._link(store, "targets", intrusion_set, identity, intrusion_set, True)
