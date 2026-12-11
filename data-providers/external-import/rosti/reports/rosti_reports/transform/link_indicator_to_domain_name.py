"""Indicator ``related-to`` its domain-name observables (the connector's ``based-on``,
converter.py:511,561; STIX 2.1 suggests ``based-on`` towards observed-data only)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import indicator_relationships


def link_indicator_to_domain_name(data: RostiReport, bundle: Bundle) -> list[Relationship]:
    """``related-to`` from each indicator to the domain-name of its pattern; an indicator or
    an observable not in the bundle is skipped."""
    return indicator_relationships(data, bundle, "domain-name")
