from enum import StrEnum

import stix2
from pycti import MarkingDefinition

from .rf_to_stix2 import (
    URL,
    Domain,
    FileHash,
    IntrusionSet,
    IPAddress,
    Malware,
    Vulnerability,
)


class RiskListType(StrEnum):
    """Recorded Future risk lists, valued with the type sent to the STIX classes."""

    IP = "IpAddress"
    DOMAIN = "InternetDomainName"
    URL = "URL"
    HASH = "Hash"
    VULN = "Vuln"


RISK_LIST_TYPE_MAPPER = {
    RiskListType.IP: {"class": IPAddress, "path": "/public/opencti/default_ip.csv"},
    RiskListType.DOMAIN: {
        "class": Domain,
        "path": "/public/opencti/default_domain.csv",
    },
    RiskListType.URL: {"class": URL, "path": "/public/opencti/default_url.csv"},
    RiskListType.HASH: {
        "class": FileHash,
        "path": "/public/opencti/default_hash.csv",
    },
    RiskListType.VULN: {
        "class": Vulnerability,
        "path": "/public/opencti/opencti_default_vulnerability_v2.csv",
    },
}

THREAT_MAP_TYPE_MAPPER = {
    "actors": {"class": IntrusionSet},
    "malware": {"class": Malware},
}

RISK_RULES_MAPPER = [
    {"rule_score": 0, "severity": "No current evidence of risk", "risk_score": "0"},
    {"rule_score": 1, "severity": "Unusual", "risk_score": "5-24"},
    {"rule_score": 2, "severity": "Suspicious", "risk_score": "25-64"},
    {"rule_score": 3, "severity": "Malicious", "risk_score": "65-89"},
    {"rule_score": 4, "severity": "Very Malicious", "risk_score": "90-99"},
    {"rule_score": 5, "severity": "Very Critical", "risk_score": "100"},
]

TLP_MAP = {
    "white": stix2.TLP_WHITE,
    "green": stix2.TLP_GREEN,
    "amber": stix2.TLP_AMBER,
    "amber+strict": stix2.MarkingDefinition(
        id=MarkingDefinition.generate_id("TLP", "TLP:AMBER+STRICT"),
        definition_type="statement",
        definition={"statement": "custom"},
        allow_custom=True,
        x_opencti_definition_type="TLP",
        x_opencti_definition="TLP:AMBER+STRICT",
    ),
    "red": stix2.TLP_RED,
}

SUPPORTED_PLAYBOOK_ALERT_CATEGORIES = [
    "domain_abuse",
    "identity_novel_exposures",
    "code_repo_leakage",
    "cyber_vulnerability",
    "third_party_risk",
]
# Not loaded when the categories option is blank: they need an extra module
OPT_IN_PLAYBOOK_ALERT_CATEGORIES = ["third_party_risk"]


# Priorities imported for each playbook alert priority threshold
PLAYBOOK_ALERT_PRIORITIES = {
    "High": ["High"],
    "Moderate": ["High", "Moderate"],
    "Informational": ["High", "Moderate", "Informational"],
}
