"""Filters applied to Flashpoint indicators before their conversion to STIX."""

from enum import StrEnum


class IndicatorType(StrEnum):
    """Indicator types users filter on."""

    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    EMAIL = "email"
    FILE = "file"
    ASN = "asn"
    TEXT = "text"
    EXTRACTED_CONFIG = "extracted_config"


# Every type name the API may return, mapped to the type users filter on.
INDICATOR_TYPE_ALIASES: dict[str, IndicatorType] = {
    "ipv4": IndicatorType.IPV4,
    "ipv4-addr": IndicatorType.IPV4,
    "ipv6": IndicatorType.IPV6,
    "ipv6-addr": IndicatorType.IPV6,
    "domain": IndicatorType.DOMAIN,
    "domain-name": IndicatorType.DOMAIN,
    "hostname": IndicatorType.DOMAIN,
    "url": IndicatorType.URL,
    "email": IndicatorType.EMAIL,
    "email-addr": IndicatorType.EMAIL,
    "file": IndicatorType.FILE,
    "md5": IndicatorType.FILE,
    "sha1": IndicatorType.FILE,
    "sha256": IndicatorType.FILE,
    "file-md5": IndicatorType.FILE,
    "file-sha1": IndicatorType.FILE,
    "file-sha256": IndicatorType.FILE,
    "file-name": IndicatorType.FILE,
    "asn": IndicatorType.ASN,
    "autonomous-system": IndicatorType.ASN,
    "text": IndicatorType.TEXT,
    "extracted_config": IndicatorType.EXTRACTED_CONFIG,
}

SKIP_REASON_EXCLUDED_TYPE = "excluded_type"


def resolve_indicator_type(raw_type: str | None) -> IndicatorType | None:
    """Return the type users filter on for a type name returned by the API.

    Args:
        raw_type: The `type` of an indicator, as returned by the API.

    Returns:
        The matching indicator type, or `None` for a missing or unknown type.
    """
    if not raw_type:
        return None
    return INDICATOR_TYPE_ALIASES.get(raw_type.strip().lower())


class IndicatorFilter:
    """Decide which indicators are skipped, based on the connector settings."""

    def __init__(self, exclude_types: list[IndicatorType]) -> None:
        """Initialize the filter.

        Args:
            exclude_types: Indicator types to skip.
        """
        self.exclude_types = set(exclude_types)

    def is_excluded_type(self, raw_type: str | None) -> bool:
        """Return whether a type name returned by the API is excluded.

        Args:
            raw_type: The `type` of an indicator or a related IoC.

        Returns:
            `True` when the type, or the type it is an alias of, is excluded.
        """
        return resolve_indicator_type(raw_type) in self.exclude_types

    def get_skip_reason(self, indicator: dict) -> str | None:
        """Return why an indicator is skipped.

        Args:
            indicator: Raw Flashpoint indicator payload.

        Returns:
            The skip reason, or `None` when the indicator is kept.
        """
        if self.is_excluded_type(indicator.get("type")):
            return SKIP_REASON_EXCLUDED_TYPE
        return None
