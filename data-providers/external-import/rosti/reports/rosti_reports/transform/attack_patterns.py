"""The MITRE ATT&CK techniques (converter.py:740)."""

from stix2.v21 import AttackPattern, ExternalReference

from shared.transformer import StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import MITRE_SOURCE, mitre_entries, record_dates


class AttackPatternsCreator(StixObjectCreator[RostiReport, AttackPattern]):
    """One attack pattern per ``techniques`` entry, once per MITRE id; the id is
    the ``mitre-attack`` external reference."""

    def transform(self, item: RostiReport) -> list[AttackPattern]:
        found: dict[str, AttackPattern] = {}
        for entry in mitre_entries(item, "techniques"):
            key = entry.id or entry.description
            if key in found:
                continue
            references = (
                [ExternalReference(source_name=MITRE_SOURCE, external_id=entry.id)] if entry.id else None
            )
            found[key] = AttackPattern(
                name=entry.description, external_references=references, **record_dates(item)
            )
        return list(found.values())
