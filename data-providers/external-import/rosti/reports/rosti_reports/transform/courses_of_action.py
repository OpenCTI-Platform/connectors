"""The MITRE ATT&CK mitigations (converter.py:743)."""

from stix2.v21 import CourseOfAction, ExternalReference

from shared.transformer import StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import MITRE_SOURCE, mitre_entries, record_dates


class CoursesOfActionCreator(StixObjectCreator[RostiReport, CourseOfAction]):
    """One course of action per ``mitigations`` entry, once per MITRE id."""

    def transform(self, item: RostiReport) -> list[CourseOfAction]:
        found: dict[str, CourseOfAction] = {}
        for entry in mitre_entries(item, "mitigations"):
            key = entry.id or entry.description
            if key in found:
                continue
            references = (
                [ExternalReference(source_name=MITRE_SOURCE, external_id=entry.id)] if entry.id else None
            )
            found[key] = CourseOfAction(
                name=entry.description, external_references=references, **record_dates(item)
            )
        return list(found.values())
