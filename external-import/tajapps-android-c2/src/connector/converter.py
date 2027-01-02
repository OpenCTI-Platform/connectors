"""Conversion of the indicators of the feed to STIX objects."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from connector.countries import country_name
from connectors_sdk.models import (
    URL,
    BaseIdentifiedObject,
    Country,
    DomainName,
    ExternalReference,
    File,
    Indicator,
    IPV4Address,
    IPV6Address,
    KillChainPhase,
    Malware,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import HashAlgorithm, RelationshipType
from tajapps_client import FeedIndicator

DESCRIPTIONS = {
    "c2": (
        "Command-and-control server of Android malware{family}. "
        "Found by running the sample on a virtual Android device."
    ),
    "delivery": (
        "Site that delivers Android malware{family}. "
        "Found by visiting it as an Android phone."
    ),
    "payload": (
        "Android malware{family}, SHA-256 of the APK file. "
        "Analysed on a virtual Android device."
    ),
}
LABELS = {
    "c2": "c2",
    "delivery": "malware-delivery",
    "payload": "malware-payload",
}
KILL_CHAIN_PHASES = {"c2": "command-and-control", "delivery": "initial-access"}
# OpenCTI's built-in decay rules revoke an indicator when its score reaches 20.
REVOKE_SCORE = 20
MAIN_OBSERVABLE_TYPES = {
    "domain": "Domain-Name",
    "ipv4": "IPv4-Addr",
    "ipv4_port": "IPv4-Addr",
    "ipv6": "IPv6-Addr",
    "ipv6_port": "IPv6-Addr",
    "url": "Url",
    "sha256": "StixFile",
}


class StixConverter:
    """Convert indicators of the feed, with their malware family and observables."""

    def __init__(self, create_observables: bool = True) -> None:
        """Build the objects shared by every indicator."""
        self.create_observables = create_observables
        self.author = OrganizationAuthor(
            name="TAJ APPS",
            description=(
                "Publisher of the TajApps Android C2 Feed: command-and-control servers, "
                "delivery sites and APK hashes of Android malware."
            ),
            contact_information="support@tajapps.com",
            external_references=[
                ExternalReference(
                    source_name="TajApps Android C2 Feed",
                    url="https://tajapps.com/feed/",
                )
            ],
        )
        self.tlp_clear = TLPMarking(level="clear")
        self.tlp_amber = TLPMarking(level="amber")

    @property
    def common_objects(self) -> list[BaseIdentifiedObject]:
        """The objects that the others refer to: they go in every bundle."""
        return [self.author, self.tlp_clear, self.tlp_amber]

    def convert(self, indicator: FeedIndicator) -> list[BaseIdentifiedObject]:
        """Convert one indicator to STIX objects.

        Raises:
            ValueError: If the value cannot be converted.
        """
        stix_indicator = self._indicator(indicator)
        marking = self._marking(indicator)
        objects: list[BaseIdentifiedObject] = [stix_indicator]

        observable = None
        if self.create_observables:
            observable = self._observable(indicator)
            objects += [
                observable,
                self._relationship(
                    stix_indicator, RelationshipType.BASED_ON, observable, marking
                ),
            ]

        if indicator.status == "withdrawn":
            return objects

        if indicator.family:
            objects += self._malware(indicator, stix_indicator, marking)
        if observable:
            objects += self._apk_links(indicator, observable, marking)
        return objects

    def _indicator(self, indicator: FeedIndicator) -> Indicator:
        """Build the indicator. One that is over is expired: OpenCTI then revokes it.

        OpenCTI counts the decay from `valid_from`. A server or a site that is live now
        is therefore valid from now: from its first sighting, an old one would already
        be expired. The first sighting is in the description. An APK does not go
        offline: it is valid from its first sighting.
        """
        now = datetime.now(timezone.utc)
        ended_at = min(indicator.ended_at or now, now)
        valid_from = indicator.first_seen or ended_at - timedelta(seconds=1)
        if indicator.status == "live":
            if indicator.indicator_class != "payload":
                valid_from = now
            valid_until = indicator.valid_until
            if valid_until and valid_until <= valid_from:
                valid_until = None
        else:
            valid_until = max(ended_at, valid_from + timedelta(seconds=1))

        phase = KILL_CHAIN_PHASES.get(indicator.indicator_class)
        return Indicator(
            name=indicator.value,
            description=_description(indicator),
            pattern=stix_pattern(indicator.value_type, indicator.value),
            pattern_type="stix",
            main_observable_type=MAIN_OBSERVABLE_TYPES[indicator.value_type],
            indicator_types=[
                "unknown" if indicator.status == "withdrawn" else "malicious-activity"
            ],
            platforms=["android"],
            valid_from=valid_from,
            valid_until=valid_until,
            kill_chain_phases=(
                [KillChainPhase(chain_name="mitre-mobile-attack", phase_name=phase)]
                if phase
                else None
            ),
            score=compute_score(indicator),
            labels=[LABELS[indicator.indicator_class]],
            author=self.author,
            markings=[self._marking(indicator)],
            external_references=_references(indicator),
        )

    def _observable(self, indicator: FeedIndicator) -> Any:
        """Build the observable. The port of a server is only in the indicator's pattern."""
        properties: dict[str, Any] = {
            "author": self.author,
            "markings": [self._marking(indicator)],
            "labels": [LABELS[indicator.indicator_class]],
        }
        has_port = indicator.value_type.endswith("_port")
        if indicator.status == "live" or not has_port:
            # When one port of an address is over, the address can still be live on
            # another one: do not touch its score.
            properties["score"] = compute_score(indicator)
            properties["description"] = _description(indicator)

        match indicator.value_type:
            case "domain":
                return DomainName(value=indicator.value, **properties)
            case "ipv4" | "ipv4_port":
                return IPV4Address(value=_host(indicator), **properties)
            case "ipv6" | "ipv6_port":
                return IPV6Address(value=_host(indicator), **properties)
            case "url":
                return URL(value=indicator.value, **properties)
            case _:
                return self._file(indicator.value, **properties)

    def _malware(
        self, indicator: FeedIndicator, stix_indicator: Indicator, marking: TLPMarking
    ) -> list[BaseIdentifiedObject]:
        """Build the malware family and the countries it targets."""
        malware = Malware(
            name=indicator.family,
            is_family=True,
            author=self.author,
            markings=[self.tlp_clear],
        )
        objects: list[BaseIdentifiedObject] = [
            malware,
            self._relationship(
                stix_indicator, RelationshipType.INDICATES, malware, marking
            ),
        ]
        for code in indicator.countries:
            country = self._country(code)
            if country:
                objects += [
                    country,
                    self._relationship(
                        malware, RelationshipType.TARGETS, country, marking
                    ),
                ]
        return objects

    def _apk_links(
        self, indicator: FeedIndicator, observable: Any, marking: TLPMarking
    ) -> list[BaseIdentifiedObject]:
        """Link the server or the site to the APKs that use it or come from it."""
        objects: list[BaseIdentifiedObject] = []
        for sha256 in indicator.apk_sha256:
            apk = self._file(sha256, author=self.author, markings=[marking])
            if indicator.indicator_class == "delivery":
                source, target, text = observable, apk, "Delivers this APK"
            else:
                source, target, text = apk, observable, "Uses this C2 server"
            objects += [
                apk,
                self._relationship(
                    source, RelationshipType.RELATED_TO, target, marking, text
                ),
            ]
        return objects

    @staticmethod
    def _file(sha256: str, **properties: Any) -> File:
        return File(
            hashes={HashAlgorithm.SHA256: sha256.lower()},
            mime_type="application/vnd.android.package-archive",
            **properties,
        )

    @staticmethod
    def _country(code: str) -> Country | None:
        """Build a country with its name only.

        No author and no code as an alias: either would change a country that is
        already in the platform (OpenCTI would rename it or set its author).
        """
        name = country_name(code)
        return Country(name=name) if name else None

    def _relationship(
        self,
        source: Any,
        relationship_type: RelationshipType,
        target: Any,
        marking: TLPMarking,
        description: str | None = None,
    ) -> Relationship:
        return Relationship(
            type=relationship_type,
            source=source,
            target=target,
            description=description,
            author=self.author,
            markings=[marking],
        )

    def _marking(self, indicator: FeedIndicator) -> TLPMarking:
        return self.tlp_clear if indicator.shareable else self.tlp_amber


def compute_score(indicator: FeedIndicator) -> int:
    """Live: the feed's confidence, above 20. Over: 20 or less. Withdrawn: 0.

    A live score is always above the score at which OpenCTI revokes, and never equal to
    the score of an indicator that is over.

    OpenCTI also ignores a live score that the same source already sent for that
    indicator (it is in the decay history): it would stay revoked although the server is
    live again. So each comeback has its own score: 1 lower each time, then, after 21,
    the scores above the confidence. They are all different for 80 comebacks. The score
    of an indicator that is over is not kept in that history: it can stay the same.
    """
    if indicator.status == "withdrawn":
        return 0
    if indicator.status == "dead":
        return min(indicator.certainty * 3 // 10, REVOKE_SCORE)
    first = max(indicator.certainty, REVOKE_SCORE + 1)
    scores = [*range(first, REVOKE_SCORE, -1), *range(first + 1, 101)]
    return scores[indicator.revivals % len(scores)]


def stix_pattern(value_type: str, value: str) -> str:
    """Build the STIX pattern of a value.

    Raises:
        ValueError: If the port is not a number or the type is unknown.
    """
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    match value_type:
        case "domain":
            return f"[domain-name:value = '{escaped}']"
        case "ipv4":
            return f"[ipv4-addr:value = '{escaped}']"
        case "ipv6":
            return f"[ipv6-addr:value = '{escaped}']"
        case "ipv4_port" | "ipv6_port":
            host, _, port = escaped.rpartition(":")
            address_type = value_type.replace("_port", "-addr")
            return (
                f"[network-traffic:dst_ref.type = '{address_type}' AND "
                f"network-traffic:dst_ref.value = '{host.strip('[]')}' AND "
                f"network-traffic:dst_port = {int(port)}]"
            )
        case "url":
            return f"[url:value = '{escaped}']"
        case "sha256":
            return f"[file:hashes.'SHA-256' = '{escaped.lower()}']"
        case _:
            raise ValueError(f"no STIX pattern for the type {value_type}")


def _host(indicator: FeedIndicator) -> str:
    """The address without its port."""
    if indicator.value_type.endswith("_port"):
        return indicator.value.rpartition(":")[0].strip("[]")
    return indicator.value


def _brand_names(indicator: FeedIndicator) -> str:
    """The brands with their countries: "Copec (Chile), SMBC (Japan)"."""
    names = []
    for brand in indicator.brands:
        country = country_name(brand.country) if brand.country else None
        names.append(f"{brand.name} ({country})" if country else brand.name)
    return ", ".join(names)


def _references(indicator: FeedIndicator) -> list[ExternalReference] | None:
    """The proof of the copied brand, and the APK file on MalwareBazaar."""
    if indicator.status == "withdrawn":
        return None
    references = []
    if indicator.brands and indicator.evidence_url:
        references.append(
            ExternalReference(
                source_name="TajApps Android C2 Feed: brand evidence",
                description=f"The fake app pretends to be {_brand_names(indicator)}.",
                url=indicator.evidence_url,
            )
        )
    # A network indicator can name the APK's page too: only the APK itself gets it.
    if indicator.indicator_class == "payload" and indicator.malwarebazaar_url:
        references.append(
            ExternalReference(
                source_name="MalwareBazaar",
                description="The APK file on MalwareBazaar.",
                url=indicator.malwarebazaar_url,
            )
        )
    return references or None


def _description(indicator: FeedIndicator) -> str:
    """Say what it is, and whether it can be used for blocking."""
    if indicator.status == "withdrawn":
        return "Withdrawn by TAJ APPS. Do not use it for detection or blocking."
    family = f" ({indicator.family})" if indicator.family else ""
    text = DESCRIPTIONS[indicator.indicator_class].format(family=family)
    if indicator.brands:
        text += f" The fake app pretends to be {_brand_names(indicator)}."
    if indicator.first_seen:
        text += f" First seen on {indicator.first_seen:%Y-%m-%d}."
    if indicator.status == "dead":
        text += " No longer active: for hunting, not for blocking."
    elif indicator.revivals:
        text += " It was offline before and is active again."
    return text
