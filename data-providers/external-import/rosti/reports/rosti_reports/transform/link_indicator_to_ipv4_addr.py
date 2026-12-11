"""Indicator ``related-to`` its ipv4-addr observables (the connector's ``based-on``,
converter.py:511,561; STIX 2.1 suggests ``based-on`` towards observed-data only)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import indicator_relationships


def link_indicator_to_ipv4_addr(data: RostiReport, bundle: Bundle) -> list[Relationship]:
    """``related-to`` from each indicator to the ipv4-addr of its pattern; an indicator or
    an observable not in the bundle is skipped."""
    return indicator_relationships(data, bundle, "ipv4-addr")
