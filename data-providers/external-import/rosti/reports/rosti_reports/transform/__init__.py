"""STIX 2.1 transform of a Rösti report: the report, its indicators and
observables, MITRE ATT&CK objects and vulnerabilities.

The mapping is learnt from the connector (``external-import/rosti/src/connector/``
``converter.py``, ``data_processors/reports_processor.py``). The author, markings,
confidence, default score and OpenCTI ids are left to the connector. One file per
part: one object creator per STIX type and one link function per pair of linked
types, sharing plain functions through ``base``.
"""

from rosti_reports.transform.attack_patterns import AttackPatternsCreator
from rosti_reports.transform.campaigns import CampaignsCreator
from rosti_reports.transform.courses_of_action import CoursesOfActionCreator
from rosti_reports.transform.domain_names import DomainNamesCreator
from rosti_reports.transform.email_addresses import EmailAddressesCreator
from rosti_reports.transform.files import FilesCreator
from rosti_reports.transform.indicator import IndicatorCreator
from rosti_reports.transform.intrusion_sets import IntrusionSetsCreator
from rosti_reports.transform.ipv4_addresses import IPv4AddressesCreator
from rosti_reports.transform.ipv6_addresses import IPv6AddressesCreator
from rosti_reports.transform.mutexes import MutexesCreator
from rosti_reports.transform.report import ReportCreator
from rosti_reports.transform.urls import UrlsCreator
from rosti_reports.transform.vulnerabilities import VulnerabilitiesCreator
from rosti_reports.transform.link_domain_name_to_ipv4_addr import link_domain_name_to_ipv4_addr
from rosti_reports.transform.link_domain_name_to_ipv6_addr import link_domain_name_to_ipv6_addr
from rosti_reports.transform.link_indicator_to_domain_name import link_indicator_to_domain_name
from rosti_reports.transform.link_indicator_to_email_addr import link_indicator_to_email_addr
from rosti_reports.transform.link_indicator_to_file import link_indicator_to_file
from rosti_reports.transform.link_indicator_to_ipv4_addr import link_indicator_to_ipv4_addr
from rosti_reports.transform.link_indicator_to_ipv6_addr import link_indicator_to_ipv6_addr
from rosti_reports.transform.link_indicator_to_mutex import link_indicator_to_mutex
from rosti_reports.transform.link_indicator_to_url import link_indicator_to_url
from rosti_reports.transform.link_objects_to_report import link_objects_to_report

__all__ = [
    "AttackPatternsCreator",
    "CampaignsCreator",
    "CoursesOfActionCreator",
    "DomainNamesCreator",
    "EmailAddressesCreator",
    "FilesCreator",
    "IPv4AddressesCreator",
    "IPv6AddressesCreator",
    "IndicatorCreator",
    "IntrusionSetsCreator",
    "MutexesCreator",
    "ReportCreator",
    "UrlsCreator",
    "VulnerabilitiesCreator",
    "link_domain_name_to_ipv4_addr",
    "link_domain_name_to_ipv6_addr",
    "link_indicator_to_domain_name",
    "link_indicator_to_email_addr",
    "link_indicator_to_file",
    "link_indicator_to_ipv4_addr",
    "link_indicator_to_ipv6_addr",
    "link_indicator_to_mutex",
    "link_indicator_to_url",
    "link_objects_to_report",
]
