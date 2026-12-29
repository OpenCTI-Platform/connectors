"""The MITRE ATT&CK campaigns (converter.py:747)."""

from stix2.v21 import Campaign

from shared.transformer import StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import mitre_entries, record_dates, unique


class CampaignsCreator(StixObjectCreator[RostiReport, Campaign]):
    """One campaign per ``campaigns`` entry, once per name."""

    def transform(self, item: RostiReport) -> list[Campaign]:
        names = unique(entry.description for entry in mitre_entries(item, "campaigns"))
        return [Campaign(name=name, **record_dates(item)) for name in names]
