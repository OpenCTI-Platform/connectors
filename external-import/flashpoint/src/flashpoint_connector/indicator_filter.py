"""Filters applied to Flashpoint indicators before their conversion to STIX."""

from typing import Literal

IndicatorType = Literal[
    "ipv4",
    "ipv6",
    "domain",
    "url",
    "email",
    "file",
    "asn",
    "text",
    "extracted_config",
]

# Every type name the API may return, mapped to the type users filter on.
INDICATOR_TYPE_ALIASES: dict[str, IndicatorType] = {
    "ipv4": "ipv4",
    "ipv4-addr": "ipv4",
    "ipv6": "ipv6",
    "ipv6-addr": "ipv6",
    "domain": "domain",
    "domain-name": "domain",
    "hostname": "domain",
    "url": "url",
    "email": "email",
    "email-addr": "email",
    "file": "file",
    "md5": "file",
    "sha1": "file",
    "sha256": "file",
    "file-md5": "file",
    "file-sha1": "file",
    "file-sha256": "file",
    "file-name": "file",
    "asn": "asn",
    "autonomous-system": "asn",
    "text": "text",
    "extracted_config": "extracted_config",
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

    def get_skip_reason(self, indicator: dict) -> str | None:
        """Return why an indicator is skipped.

        Args:
            indicator: Raw Flashpoint indicator payload.

        Returns:
            The skip reason, or `None` when the indicator is kept.
        """
        indicator_type = resolve_indicator_type(indicator.get("type"))
        if indicator_type in self.exclude_types:
            return SKIP_REASON_EXCLUDED_TYPE
        return None
