"""Convert Cyble Vision IOCs into OpenCTI objects.

Each IOC becomes an Indicator (and, optionally, an Observable linked to it with
"based-on"). Related threat actors and malware become Threat Actor Groups and
Malware that the Indicator "indicates", detailed from their Cyble profiles when
available. The IOC's target countries, regions and industries are linked to the
Indicator with "related-to" (OpenCTI does not let an Indicator "target").

Object IDs are derived from the IOC value, so an IOC seen again updates the
existing objects instead of creating new ones. Values are kept as Cyble sends
them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Protocol

from connector.helpers import (
    MappingContext,
    from_epoch,
    locations_and_sectors,
    names,
    relationship,
    texts,
)
from connector.profile_mapper import malware_objects, threat_actor_objects
from connectors_sdk.models import (
    URL,
    BaseIdentifiedEntity,
    DomainName,
    EmailAddress,
    File,
    Indicator,
    IPV4Address,
    IPV6Address,
)
from connectors_sdk.models.base_custom_observable_entity import (
    BaseCustomObservableEntity,
)
from connectors_sdk.models.enums import HashAlgorithm, RelationshipType
from pycti import CustomObservableCryptocurrencyWallet
from pycti import Indicator as PyctiIndicator
from pydantic import Field
from stix2 import Indicator as Stix2Indicator

__all__ = ["IOC_TYPES", "MappingContext", "UnsupportedIocType", "map_ioc"]

CONFIDENCE = {"high": 80, "medium": 50, "low": 20}


class CryptocurrencyWallet(BaseCustomObservableEntity):
    """OpenCTI Cryptocurrency-Wallet observable."""

    value: str = Field(description="The wallet address.", min_length=1)

    def to_stix2_object(self) -> CustomObservableCryptocurrencyWallet:
        """Make stix object."""
        return CustomObservableCryptocurrencyWallet(
            value=self.value,
            **self._common_stix2_properties(),
        )


def _hash_file(algorithm: HashAlgorithm) -> Callable[..., File]:
    def build(value: str, **kwargs: Any) -> File:
        return File(hashes={algorithm: value}, **kwargs)

    return build


@dataclass(frozen=True)
class IocType:
    """How one Cyble IOC type maps to OpenCTI."""

    observable: Callable[..., BaseIdentifiedEntity]
    pattern_path: str
    main_observable_type: str


IOC_TYPES: dict[str, IocType] = {
    "domain": IocType(DomainName, "domain-name:value", "Domain-Name"),
    "ipv4": IocType(IPV4Address, "ipv4-addr:value", "IPv4-Addr"),
    "ipv6": IocType(IPV6Address, "ipv6-addr:value", "IPv6-Addr"),
    "url": IocType(URL, "url:value", "Url"),
    "email": IocType(EmailAddress, "email-addr:value", "Email-Addr"),
    "filehash-md5": IocType(
        _hash_file(HashAlgorithm.MD5), "file:hashes.'MD5'", "StixFile"
    ),
    "filehash-sha1": IocType(
        _hash_file(HashAlgorithm.SHA1), "file:hashes.'SHA-1'", "StixFile"
    ),
    "filehash-sha256": IocType(
        _hash_file(HashAlgorithm.SHA256), "file:hashes.'SHA-256'", "StixFile"
    ),
    "wallet-address": IocType(
        CryptocurrencyWallet, "cryptocurrency-wallet:value", "Cryptocurrency-Wallet"
    ),
}


class UnsupportedIocType(ValueError):
    """The IOC type has no OpenCTI mapping."""


class ProfileLookup(Protocol):
    """Where threat actor and malware profiles come from."""

    def actor(self, name: str) -> dict[str, Any] | None: ...

    def malware(self, name: str) -> dict[str, Any] | None: ...


def stix_pattern_value(value: str) -> str:
    """Escape a value for a single-quoted STIX pattern string."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _description(ioc: dict[str, Any]) -> str | None:
    lines = []
    first_seen = from_epoch(ioc.get("first_seen"))
    if first_seen:
        lines.append(f"First seen by Cyble: {first_seen:%Y-%m-%d %H:%M:%S} UTC")
    sources = texts(ioc.get("sources"))
    if sources:
        lines.append(f"Sources: {', '.join(sources)}")
    rating = ioc.get("confidence_rating")
    if rating:
        lines.append(f"Cyble confidence rating: {rating}")
    return "\n".join(lines) or None


def _score(value: Any) -> int | None:
    try:
        score = int(value)
    except (TypeError, ValueError):
        return None
    return min(max(score, 0), 100)


def _finalize_indicator(
    indicator: Indicator, *, confidence: int | None, revoked: bool
) -> Stix2Indicator:
    """Add the STIX fields the SDK model does not carry."""
    stix = indicator.to_stix2_object()
    extra: dict[str, Any] = {}
    if confidence is not None:
        extra["confidence"] = confidence
    if revoked:
        extra["revoked"] = True
    if not extra:
        return stix
    properties = {key: value for key, value in stix.items() if key != "id"}
    # Same deterministic ID as the SDK model (from the pattern).
    return Stix2Indicator(
        id=PyctiIndicator.generate_id(pattern=indicator.pattern),
        **{**properties, **extra},
        allow_custom=True,
    )


def map_ioc(
    ioc: dict[str, Any], ctx: MappingContext, profiles: ProfileLookup | None = None
) -> list[Any]:
    """Return the OpenCTI objects for one IOC.

    Threats are detailed from ``profiles`` when given, else named only.
    Raises ``UnsupportedIocType`` for types without a mapping, and
    ``ValueError`` for an IOC without a value.
    """
    value = str(ioc.get("ioc") or "").strip()
    if not value:
        raise ValueError("IOC has no value")
    ioc_type = str(ioc.get("ioc_type") or "").strip()
    mapping = IOC_TYPES.get(ioc_type.lower())
    if mapping is None:
        raise UnsupportedIocType(ioc_type or "<missing>")

    markings = [ctx.marking]
    score = _score(ioc.get("risk_score"))
    labels = texts(ioc.get("behaviour_tags")) or None
    description = _description(ioc)
    first_seen = from_epoch(ioc.get("first_seen"))
    last_seen = from_epoch(ioc.get("last_seen"))
    # OpenCTI decay counts from valid_from, so it starts at the latest
    # sighting; the first sighting goes in the description.
    valid_from = last_seen or first_seen
    valid_until = None
    if last_seen and ctx.indicator_validity:
        valid_until = last_seen + ctx.indicator_validity
        if valid_from and valid_until <= valid_from:
            valid_until = None
    whitelisted = ioc.get("is_whitelisted") is True

    indicator_model = Indicator(
        name=value,
        pattern=f"[{mapping.pattern_path} = '{stix_pattern_value(value)}']",
        pattern_type="stix",
        main_observable_type=mapping.main_observable_type,
        description=description,
        score=score,
        labels=labels,
        valid_from=valid_from,
        valid_until=valid_until,
        indicator_types=None if whitelisted else ["malicious-activity"],
        author=ctx.author,
        markings=markings,
    )
    indicator = _finalize_indicator(
        indicator_model,
        confidence=CONFIDENCE.get(str(ioc.get("confidence_rating") or "").lower()),
        revoked=whitelisted,
    )
    objects: list[Any] = [indicator]

    # A whitelisted IOC only revokes the Indicator: no observable, no links.
    if whitelisted:
        return objects

    if ctx.create_observables:
        observable = mapping.observable(
            value=value,
            score=score,
            labels=labels,
            author=ctx.author,
            markings=markings,
        )
        objects.append(observable)
        objects.append(
            relationship(RelationshipType.BASED_ON, indicator_model, observable, ctx)
        )

    for target in locations_and_sectors(
        ioc.get("target_countries"),
        ioc.get("target_regions"),
        ioc.get("target_industries"),
        ctx,
    ):
        objects.append(target)
        objects.append(
            relationship(RelationshipType.RELATED_TO, indicator_model, target, ctx)
        )

    for name in names(ioc.get("related_threat_actors")):
        actor, extra = threat_actor_objects(
            name, profiles.actor(name) if profiles else None, ctx
        )
        objects.append(actor)
        objects.append(
            relationship(RelationshipType.INDICATES, indicator_model, actor, ctx)
        )
        objects.extend(extra)
    for name in names(ioc.get("related_malware")):
        malware, extra = malware_objects(
            name, profiles.malware(name) if profiles else None, ctx
        )
        objects.append(malware)
        objects.append(
            relationship(RelationshipType.INDICATES, indicator_model, malware, ctx)
        )
        objects.extend(extra)
    return objects
