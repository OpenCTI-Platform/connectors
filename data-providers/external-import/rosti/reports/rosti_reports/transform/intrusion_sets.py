"""The MITRE ATT&CK groups (converter.py:746)."""

from stix2.v21 import IntrusionSet

from shared.transformer import StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import mitre_entries, record_dates, unique


class IntrusionSetsCreator(StixObjectCreator[RostiReport, IntrusionSet]):
    """One intrusion set per ``groups`` entry, once per name."""

    def transform(self, item: RostiReport) -> list[IntrusionSet]:
        names = unique(entry.description for entry in mitre_entries(item, "groups"))
        return [IntrusionSet(name=name, **record_dates(item)) for name in names]
