"""Filters applied to Flashpoint indicators before their conversion to STIX."""

from datetime import datetime, timedelta, timezone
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


class Verdict(StrEnum):
    """Flashpoint verdicts, defined from the lowest to the highest."""

    INFORMATIONAL = "informational"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"

    @property
    def rank(self) -> int:
        """Position of the verdict, from 0 for the lowest."""
        return list(Verdict).index(self)

    @property
    def score(self) -> int:
        """OpenCTI score given to an indicator with this verdict."""
        scores = {
            Verdict.INFORMATIONAL: 60,
            Verdict.SUSPICIOUS: 80,
            Verdict.MALICIOUS: 100,
        }
        return scores[self]


SKIP_REASON_EXCLUDED_TYPE = "excluded_type"
SKIP_REASON_BELOW_MIN_VERDICT = "below_min_verdict"
SKIP_REASON_NO_VERDICT = "no_verdict"
SKIP_REASON_TOO_OLD = "too_old"
SKIP_REASON_NO_ATTRIBUTION = "no_attribution"

# Sighting tag prefixes the converter turns into Intrusion-Set and Malware.
ATTRIBUTION_TAG_PREFIXES = ("actor:", "malware:")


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


def resolve_verdict(indicator: dict) -> Verdict | None:
    """Return the Flashpoint verdict of an indicator.

    Args:
        indicator: Raw Flashpoint indicator payload.

    Returns:
        The verdict, or `None` when it is missing or unknown.
    """
    score = indicator.get("score") or {}
    raw_verdict = score.get("value")
    if not isinstance(raw_verdict, str):
        return None
    try:
        return Verdict(raw_verdict.strip().lower())
    except ValueError:
        return None


def _parse_datetime(value: object) -> datetime | None:
    """Parse an ISO-8601 datetime of the API, read as UTC when it has no offset."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def resolve_last_seen(indicator: dict) -> datetime | None:
    """Return the date an indicator was last seen.

    Args:
        indicator: Raw Flashpoint indicator payload.

    Returns:
        `last_seen_at`, or the date of the latest sighting when it is missing,
        or `None` when the indicator has neither.
    """
    last_seen = _parse_datetime(indicator.get("last_seen_at"))
    if last_seen is not None:
        return last_seen

    latest_sighting = indicator.get("latest_sighting") or {}
    return _parse_datetime(latest_sighting.get("sighted_at"))


def _collect_sighting_tags(indicator: dict) -> list[str]:
    """Return the tags of the sightings and of the latest sighting."""
    sightings = list(indicator.get("sightings") or [])
    latest_sighting = indicator.get("latest_sighting")
    if latest_sighting:
        sightings.append(latest_sighting)

    return [
        tag
        for sighting in sightings
        for tag in (sighting.get("tags") or [])
        if isinstance(tag, str)
    ]


def _is_attribution_tag(tag: str) -> bool:
    """Return whether a tag is an `actor:` or `malware:` tag with a name."""
    for prefix in ATTRIBUTION_TAG_PREFIXES:
        if not tag.startswith(prefix):
            continue
        name = tag[len(prefix) :].strip()
        if name:
            return True
    return False


def has_attribution(indicator: dict) -> bool:
    """Return whether an indicator is attributed to an actor or a malware.

    Args:
        indicator: Raw Flashpoint indicator payload.

    Returns:
        `True` when a tag of its sightings (or of its latest sighting) is an
        `actor:` or `malware:` tag with a name.
    """
    return any(_is_attribution_tag(tag) for tag in _collect_sighting_tags(indicator))


class IndicatorFilter:
    """Decide which indicators are skipped, based on the connector settings."""

    def __init__(
        self,
        exclude_types: list[IndicatorType],
        min_verdict: Verdict | None = None,
        keep_no_verdict: bool = False,
        max_age: timedelta | None = None,
        require_attribution: bool = False,
    ) -> None:
        """Initialize the filter.

        Args:
            exclude_types: Indicator types to skip.
            min_verdict: Lowest verdict kept. No indicator is skipped for its
                verdict when it is `None`.
            keep_no_verdict: Whether indicators without a verdict are kept when
                `min_verdict` is set.
            max_age: Skip indicators last seen longer ago than this duration.
                No indicator is skipped for its age when it is `None`.
            require_attribution: Whether to skip indicators not attributed to
                an actor or a malware.
        """
        self.exclude_types = set(exclude_types)
        self.min_verdict = min_verdict
        self.keep_no_verdict = keep_no_verdict
        self.max_age = max_age
        self.require_attribution = require_attribution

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
        verdict_skip_reason = self._get_verdict_skip_reason(indicator)
        if verdict_skip_reason is not None:
            return verdict_skip_reason
        if self._is_too_old(indicator):
            return SKIP_REASON_TOO_OLD
        if self.require_attribution and not has_attribution(indicator):
            return SKIP_REASON_NO_ATTRIBUTION
        return None

    def _get_verdict_skip_reason(self, indicator: dict) -> str | None:
        """Return why an indicator is skipped for its verdict.

        `extracted_config` indicators are never skipped for their verdict:
        Flashpoint gives them all the lowest one.
        """
        if self.min_verdict is None:
            return None

        indicator_type = resolve_indicator_type(indicator.get("type"))
        if indicator_type == IndicatorType.EXTRACTED_CONFIG:
            return None

        verdict = resolve_verdict(indicator)
        if verdict is None:
            if self.keep_no_verdict:
                return None
            return SKIP_REASON_NO_VERDICT

        is_below_min_verdict = verdict.rank < self.min_verdict.rank
        if is_below_min_verdict:
            return SKIP_REASON_BELOW_MIN_VERDICT
        return None

    def _is_too_old(self, indicator: dict) -> bool:
        """Return whether an indicator was last seen longer ago than `max_age`.

        Indicators without a date are kept.
        """
        if self.max_age is None:
            return False

        last_seen = resolve_last_seen(indicator)
        if last_seen is None:
            return False

        oldest_date_kept = datetime.now(tz=timezone.utc) - self.max_age
        return last_seen < oldest_date_kept
