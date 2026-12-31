"""The email-addr observables of the IOCs (converter.py)."""

from stix2.v21 import EmailAddress

from shared.transformer import Criticality, StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import build_observable, observable_specs


class EmailAddressesCreator(StixObjectCreator[RostiReport, EmailAddress]):
    """The ``email-addr`` of the IOCs, once per value. The connector's score, labels and
    description of observables have no STIX property: they are not carried."""

    criticality = Criticality.NICE_TO_HAVE

    def transform(self, item: RostiReport) -> list[EmailAddress]:
        return [build_observable(spec) for spec in observable_specs(item, "email-addr")]
