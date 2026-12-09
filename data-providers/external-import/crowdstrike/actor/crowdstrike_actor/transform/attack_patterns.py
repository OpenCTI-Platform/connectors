"""ATT&CK techniques -> attack patterns the intrusion set ``uses`` (importer.py:278)."""

from collections.abc import Iterable
from typing import Any

from stix2 import MemoryStore
from stix2.v21 import AttackPattern, ExternalReference

from crowdstrike_actor.transform.base import IntrusionSetStep
from crowdstrike_actor.transform.intrusion_set import TTP_IDS


class AddAttackPatterns(IntrusionSetStep):
    """Attack patterns of the ATT&CK techniques the intrusion set uses."""

    def add_context(self, store: MemoryStore, intrusion_set: Any) -> None:
        for technique_id in self._technique_ids(intrusion_set.get(TTP_IDS) or []):
            attack_pattern = AttackPattern(
                name=technique_id,
                external_references=[
                    ExternalReference(source_name="mitre-attack", external_id=technique_id)
                ],
                **self._dates(intrusion_set),
            )
            store.add(attack_pattern)
            self._link(store, "uses", intrusion_set, attack_pattern, intrusion_set, True)

    @staticmethod
    def _technique_ids(ttp_ids: Iterable[Any]) -> list[str]:
        """ATT&CK technique ids of ``<actor>_<tactic>_<technique>`` entries (importer.py:303)."""
        techniques: dict[str, None] = {}
        for ttp_id in ttp_ids:
            if not isinstance(ttp_id, str):
                continue
            parts = ttp_id.split("_")
            if len(parts) >= 3 and parts[2].startswith("T"):
                techniques[parts[2]] = None
        return list(techniques)
