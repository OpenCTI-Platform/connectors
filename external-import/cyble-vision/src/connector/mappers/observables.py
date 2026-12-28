"""Helpers to turn Vision values into STIX observables."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from connector.mappers.common import AlertContext
from connectors_sdk.models import (
    URL,
    BaseIdentifiedEntity,
    DomainName,
    Indicator,
    IPV4Address,
    IPV6Address,
    Relationship,
)
from connectors_sdk.models.enums import RelationshipType

# Labels of letters, digits and hyphens (underscores too, which real DNS names
# carry), then an alphabetic or IDN top-level label: rejects emails,
# "host:8443", "1.2.3.4:8080" and paths.
_HOSTNAME = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$"
)
# File extensions that look like a top-level label but are not one, so a
# file name such as "invoice.pdf" does not become a Domain-Name.
_FILE_EXTENSIONS = {
    "bat", "bin", "cfg", "csv", "dat", "dll", "doc", "docm", "docx", "exe",
    "gif", "gz", "htm", "html", "ini", "iso", "jar", "jpeg", "jpg", "js",
    "json", "lnk", "log", "msi", "pdf", "php", "png", "ps1", "rar", "rtf",
    "svg", "sys", "tar", "tmp", "txt", "vbs", "xls", "xlsm", "xlsx",
    "xml", "yaml", "yml",
}  # fmt: skip


def is_hostname(text: str) -> bool:
    """True for a syntactically valid DNS name with a real-looking TLD."""
    lowered = text.lower()
    if not _HOSTNAME.match(lowered):
        return False
    return lowered.rsplit(".", 1)[-1] not in _FILE_EXTENSIONS


def observable_from_value(
    value: Any, context: AlertContext, *, create_indicator: bool = False
) -> BaseIdentifiedEntity | None:
    """Build an IP, domain, or URL observable from a string value."""
    if value is None:
        return None
    if isinstance(value, list):
        value = value[0] if value else None
        if value is None:
            return None
    text = str(value).strip()
    if not text:
        return None

    kwargs = context.observable_kwargs()
    if create_indicator:
        kwargs = {**kwargs, "create_indicator": True}

    if text.startswith(("http://", "https://")):
        return URL(value=text, **kwargs)

    try:
        parsed = ipaddress.ip_address(text.split("/")[0])
    except ValueError:
        parsed = None

    if parsed is not None:
        if parsed.version == 4:
            return IPV4Address(value=text, **kwargs)
        return IPV6Address(value=text, **kwargs)

    domain = text.rstrip(".")
    if is_hostname(domain):
        return DomainName(value=domain, **kwargs)
    return None


# STIX pattern object and OpenCTI main observable type for each observable.
_PATTERN_TYPES = {
    DomainName: ("domain-name", "Domain-Name"),
    IPV4Address: ("ipv4-addr", "IPv4-Addr"),
    IPV6Address: ("ipv6-addr", "IPv6-Addr"),
    URL: ("url", "Url"),
}


def stix_pattern_value(value: str) -> str:
    """Escape a value for a single-quoted STIX pattern string."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def indicator_for(
    observable: BaseIdentifiedEntity | None,
    context: AlertContext,
    *,
    description: str | None = None,
    score: int | None = None,
) -> Indicator | None:
    """Build an Indicator matching an observable's type, or None.

    The pattern comes from the observable itself, so an IP-hosted phishing
    page gets an ``ipv4-addr`` pattern rather than a ``domain-name`` one.
    """
    if observable is None or type(observable) not in _PATTERN_TYPES:
        return None
    pattern_object, main_type = _PATTERN_TYPES[type(observable)]
    value = observable.value
    return Indicator(
        name=value,
        pattern=f"[{pattern_object}:value = '{stix_pattern_value(value)}']",
        pattern_type="stix",
        main_observable_type=main_type,
        description=description,
        score=score,
        labels=context.labels,
        author=context.author,
        markings=context.markings,
        external_references=context.external_references,
        created=context.created,
        valid_from=context.created,
    )


def attach_related(
    source: BaseIdentifiedEntity,
    context: AlertContext,
    *targets: BaseIdentifiedEntity | None,
    relationship_type: RelationshipType = RelationshipType.RELATED_TO,
) -> list[BaseIdentifiedEntity]:
    """Return source, each target, and a relationship from source to target.

    OpenCTI only shows entities on an Incident page when a relationship
    exists. Sending them in the same bundle is not enough.
    """
    objects: list[BaseIdentifiedEntity] = [source]
    seen: set[str] = set()
    for target in targets:
        if target is None:
            continue
        stix_id = target.to_stix2_object()["id"]
        if stix_id in seen:
            continue
        seen.add(stix_id)
        objects.append(target)
        objects.append(
            Relationship(
                type=relationship_type,
                source=source,
                target=target,
                author=context.author,
                markings=context.markings,
            )
        )
    return objects
