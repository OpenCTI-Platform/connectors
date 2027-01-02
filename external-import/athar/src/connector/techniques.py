"""ATT&CK techniques named by the Athar rules."""

import re

from athar_client import Rule

TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)

# OpenCTI overwrites the name of a technique on upsert: sending the ATT&CK ID as
# name would rename the existing one, so only the official name is ever sent.
TECHNIQUE_NAMES = {
    "T1036": "Masquerading",
    "T1087.002": "Domain Account",
    "T1090": "Proxy",
    "T1105": "Ingress Tool Transfer",
    "T1189": "Drive-by Compromise",
    "T1190": "Exploit Public-Facing Application",
    "T1219": "Remote Access Tools",
    "T1557": "Adversary-in-the-Middle",
    "T1572": "Protocol Tunneling",
    "T1583": "Acquire Infrastructure",
    "T1583.002": "DNS Server",
    "T1587.003": "Digital Certificates",
    "T1588.001": "Malware",
    "T1588.002": "Tool",
    "T1588.007": "Artificial Intelligence",
    "T1595": "Active Scanning",
    "T1608.001": "Upload Malware",
}


def technique_ids(rule: Rule) -> list[str]:
    """Return the ATT&CK IDs tagged on a rule, without duplicates."""
    matches = (TECHNIQUE_TAG.match(tag) for tag in rule.tags)
    return list(dict.fromkeys(match.group(1).upper() for match in matches if match))
