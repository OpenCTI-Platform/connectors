"""Best-effort extraction of IOCs from the free text of analyst notes."""

import ipaddress
import logging

from ioc_finder import find_iocs

# Same names as the entity types of the Recorded Future API, so that an extracted
# IOC goes through the code path of a tagged entity.
URL = "URL"
IP_ADDRESS = "IpAddress"
DOMAIN = "InternetDomainName"
HASH = "Hash"

# ioc_fanger logs every refang attempt at DEBUG, which floods the connector logs
logging.getLogger("ioc_fanger").setLevel(logging.WARNING)

_FINDER_KEYS = (
    ("urls", URL),
    ("ipv4s", IP_ADDRESS),
    ("md5s", HASH),
    ("sha1s", HASH),
    ("sha256s", HASH),
    ("domains", DOMAIN),
)


def _is_public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def extract_iocs(text: str | None) -> list[dict[str, str]]:
    """Return the URLs, IPv4 addresses, hashes and domains found in `text`.

    `ioc_finder` refangs defanged values (`hxxp`, `[.]`). The result uses the entity
    format of the Recorded Future API (`{"type": ..., "name": ...}`), without
    duplicates. Private IP addresses and URLs with credentials are ignored.
    """
    if not text:
        return []
    raw = find_iocs(
        text=text,
        parse_domain_from_url=False,
        parse_from_url_path=False,
        parse_domain_from_email_address=False,
        parse_address_from_cidr=False,
        parse_domain_name_from_xmpp_address=False,
        parse_urls_without_scheme=False,
    )
    found: dict[tuple[str, str], None] = {}
    for key, type_ in _FINDER_KEYS:
        for value in raw.get(key, []):
            if type_ == IP_ADDRESS and not _is_public_ip(value):
                continue
            # A URL with credentials (user:password@host) is not an IOC to share
            if type_ == URL and "@" in value.split("/", 3)[2]:
                continue
            if type_ == URL:
                value = value.rstrip(".,;:!?")  # end of sentence, not of the URL
            elif type_ in (HASH, DOMAIN):
                value = value.lower()
            found[(type_, value)] = None
    return [{"type": type_, "name": name} for type_, name in found]
