"""The ipv6-addr observables of the IOCs (converter.py)."""

from stix2.v21 import IPv6Address

from shared.transformer import Criticality, StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import build_observable, observable_specs


class IPv6AddressesCreator(StixObjectCreator[RostiReport, IPv6Address]):
    """The ``ipv6-addr`` of the IOCs, once per value. The connector's score, labels and
    description of observables have no STIX property: they are not carried."""

    criticality = Criticality.NICE_TO_HAVE

    def transform(self, item: RostiReport) -> list[IPv6Address]:
        return [build_observable(spec) for spec in observable_specs(item, "ipv6-addr")]
