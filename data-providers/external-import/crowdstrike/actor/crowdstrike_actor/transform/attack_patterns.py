"""ATT&CK techniques -> attack patterns (importer.py:278)."""

from shared.transformer import ObjectTransformer
from stix2.v21 import AttackPattern, ExternalReference

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.transform.base import ActorObjects


class AttackPatternsTransformer(ActorObjects, ObjectTransformer[CrowdStrikeActor, AttackPattern]):
    """The attack patterns of the actor's ATT&CK techniques, keyed by technique id."""

    stix_type = AttackPattern

    def transform(self, item: CrowdStrikeActor) -> dict[str, AttackPattern]:
        return {
            technique_id: AttackPattern(
                name=technique_id,
                external_references=[
                    ExternalReference(source_name="mitre-attack", external_id=technique_id)
                ],
                **self.record_dates(item),
            )
            for technique_id in self.technique_ids(item)
        }
