"""Domain name ``resolves-to`` ipv4-addr (converter.py:331,680)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import resolves_to_relationships


def link_domain_name_to_ipv4_addr(data: RostiReport, bundle: Bundle) -> list[Relationship]:
    """``resolves-to`` from a domain name to an address the IOCs pair with it
    (a ``domain:ip`` IOC, or the one domain of a group of IOCs); skipped when
    either is not in the bundle."""
    return resolves_to_relationships(data, bundle, "ipv4-addr")
