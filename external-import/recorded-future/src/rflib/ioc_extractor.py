"""Best-effort extraction of IOCs from free text (analyst notes, alert fragments)."""

import ipaddress
import re

# Same names as the entity types of the Recorded Future API, so that an extracted
# IOC goes through the code path of a tagged entity.
URL = "URL"
IP_ADDRESS = "IpAddress"
DOMAIN = "InternetDomainName"
HASH = "Hash"

_REFANG = (
    (re.compile(r"\bhxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
)
_URL_RE = re.compile(r"https?://[^\s<>\"'`|\])]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w.-]+")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
_HASH_RE = re.compile(r"\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b",
    re.IGNORECASE,
)
# shortcut: a file extension list instead of a TLD list, extend it when a file name
# is reported as a domain.
_NOT_A_TLD = frozenset(
    "bat bin cfg cmd conf csv dat dll doc docx exe gz htm html ini iso jar jpg js"
    " json lnk log md msi pdf php png ps1 py rar rtf sh sys tar tmp txt vbs xls xlsx"
    " xml yar yara yml zip".split()
)


def _refang(text: str) -> str:
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def extract_iocs(text: str | None) -> list[dict[str, str]]:
    """Return the URLs, IPv4 addresses, hashes and domains found in `text`.

    Defanged values (`hxxp`, `[.]`) are refanged. The result uses the entity format
    of the Recorded Future API (`{"type": ..., "name": ...}`), without duplicates.
    Private and reserved IP addresses are ignored.
    """
    if not text:
        return []
    text = _refang(text)
    found: dict[tuple[str, str], None] = {}

    for match in _URL_RE.finditer(text):
        # A URL with credentials (user:password@host) is not an IOC to share
        if "@" not in match.group().split("/", 3)[2]:
            found[(URL, match.group().rstrip(".,;:!?"))] = None
    # Hosts of URLs are not reported as domains and IPs, nor are email addresses
    # (`first.last` of `first.last@corp.com` looks like a domain).
    text = _EMAIL_RE.sub(" ", _URL_RE.sub(" ", text))

    for match in _IPV4_RE.finditer(text):
        try:
            ip = ipaddress.IPv4Address(match.group())
        except ValueError:
            continue
        if ip.is_global:
            found[(IP_ADDRESS, str(ip))] = None
    for match in _HASH_RE.finditer(text):
        found[(HASH, match.group().lower())] = None
    for match in _DOMAIN_RE.finditer(text):
        domain = match.group().lower()
        if domain.rsplit(".", 1)[1] not in _NOT_A_TLD:
            found[(DOMAIN, domain)] = None

    return [{"type": type_, "name": name} for type_, name in found]
