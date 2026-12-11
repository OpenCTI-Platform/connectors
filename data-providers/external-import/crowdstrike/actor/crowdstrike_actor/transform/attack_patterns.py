"""ATT&CK techniques -> attack patterns (importer.py:278)."""

from shared.transformer import StixObjectCreator
from stix2.v21 import AttackPattern, ExternalReference

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import record_dates, technique_ids


class AttackPatternsCreator(StixObjectCreator[CrowdStrikeActor, AttackPattern]):
    """The attack patterns of the actor's ATT&CK techniques, named by technique id."""

    def transform(self, item: CrowdStrikeActor) -> list[AttackPattern]:
        return [
            AttackPattern(
                name=technique_id,
                external_references=[
                    ExternalReference(source_name="mitre-attack", external_id=technique_id)
                ],
                **record_dates(item),
            )
            for technique_id in technique_ids(item)
        ]
