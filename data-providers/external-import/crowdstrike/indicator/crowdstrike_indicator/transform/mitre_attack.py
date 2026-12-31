"""Find the MITRE ATT&CK attack pattern of a technique, for the creator and the link
function alike, so that they agree on what a label means."""

import re
from dataclasses import dataclass, field
from functools import lru_cache

from stix2 import Filter, MemoryStore
from stix2.v21 import AttackPattern

_ID = re.compile(r"T\d{4}(\.\d{3})?")


@dataclass(frozen=True)
class MitreAttackIndex:
    """The non-revoked attack patterns of a store, by lowercase name and by MITRE id.

    A revoked pattern is ignored, so a current one of the same name wins. On two
    current patterns of one name the first wins, as in the connector
    (attack_lookup.py:158)."""

    by_name: dict[str, AttackPattern] = field(default_factory=dict)
    by_id: dict[str, AttackPattern] = field(default_factory=dict)

    def find(self, value: str) -> AttackPattern | None:
        """The pattern of a technique id (``T1059.001``) or name, ``None`` if unknown."""
        value = value.strip()
        if _ID.fullmatch(value.upper()):
            return self.by_id.get(value.upper())
        return self.by_name.get(value.lower())


def _mitre_id(pattern: AttackPattern) -> str | None:
    for reference in pattern.get("external_references") or []:
        if reference.get("source_name") == "mitre-attack" and reference.get("external_id"):
            return str(reference["external_id"]).strip().upper()
    return None


def _build(store: MemoryStore) -> MitreAttackIndex:
    index = MitreAttackIndex()
    for pattern in store.query([Filter("type", "=", "attack-pattern")]):
        if pattern.get("revoked"):
            continue
        index.by_name.setdefault(str(pattern["name"]).strip().lower(), pattern)
        mitre_id = _mitre_id(pattern)
        if mitre_id:
            index.by_id.setdefault(mitre_id, pattern)
    return index


@lru_cache(maxsize=1)
def mitre_attack_index(store: MemoryStore) -> MitreAttackIndex:
    """The index of ``store``, built on the first call and kept while the same store is
    used: the provider builds its creators on every element, the store scan is paid once."""
    return _build(store)
