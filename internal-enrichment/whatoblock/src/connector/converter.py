"""Turn an IP Intelligence answer into STIX objects for OpenCTI.

No network call happens here.
"""

from copy import deepcopy
from datetime import datetime
from typing import Any

import stix2
from connectors_sdk.models import (
    AutonomousSystem,
    BaseIdentifiedObject,
    Country,
    ExternalReference,
    File,
    IPV4Address,
    IPV6Address,
    OrganizationAuthor,
    Reference,
    Relationship,
)
from connectors_sdk.models.enums import HashAlgorithm, RelationshipType
from pycti import Indicator
from whatoblock_client import IPAnswer, iso

LABEL_PREFIX = "whatoblock:"
VERDICT_COLORS = {
    "malicious": "#d32f2f",
    "suspicious": "#f57c00",
    "known_service": "#4caf50",
}
KNOWN_SERVICE_REASONS = {
    "known_scanner",
    "ai_crawler",
    "web_crawler",
    "shared_front_end",
    "allowlisted",
}
# One fixed confidence per verdict: the score ranks addresses within a verdict,
# it is no confidence.
INDICATOR_TYPES = {
    "malicious": ("malicious-activity", 85),
    "suspicious": ("anomalous-activity", 45),
}


def build_author() -> OrganizationAuthor:
    """The author of everything the connector writes."""
    return OrganizationAuthor(
        name="whatoblock",
        description="whatoblock IP Intelligence, verdicts from honeypot sensor evidence.",
        contact_information="https://whatoblock.com",
    )


def labels_for(answer: IPAnswer) -> set[str]:
    """The whatoblock labels an answer gives an observable: the verdict and its reasons."""
    if answer.verdict == "not_seen":
        return set()
    reasons = answer.reasons
    if answer.verdict == "known_service":
        # A known service also lists what was seen from it: keep only what makes
        # it a known service.
        reasons = [r for r in reasons if r in KNOWN_SERVICE_REASONS]
    return {LABEL_PREFIX + answer.verdict} | {LABEL_PREFIX + r for r in reasons}


def indicator_wanted(
    answer: IPAnswer, now: datetime, suspicious_indicators: bool
) -> bool:
    """Whether the answer supports an indicator at `now`."""
    if answer.verdict == "malicious" or (
        answer.verdict == "suspicious" and suspicious_indicators
    ):
        return answer.valid_until is not None and answer.valid_until > now
    return False


def pattern_for(entity_type: str, ip: str) -> str:
    stix_type = "ipv6-addr" if entity_type.lower() == "ipv6-addr" else "ipv4-addr"
    return f"[{stix_type}:value = '{ip}']"


def summary(answer: IPAnswer) -> str:
    lines = [f"whatoblock verdict **{answer.verdict}**, score {answer.score}."]
    if answer.reasons:
        lines.append("Reasons: " + ", ".join(answer.reasons) + ".")
    if answer.earlier_reasons:
        lines.append("Earlier reasons: " + ", ".join(answer.earlier_reasons) + ".")
    if answer.last_seen:
        hours = answer.window.hours if answer.window else None
        lines.append(
            f"Seen from {iso(answer.first_seen)} to {iso(answer.last_seen)} "
            f"in the last {hours} hours, valid until {iso(answer.valid_until)}."
        )
    return "\n\n".join(lines)


def without_stale_labels(stix_object: dict[str, Any], keep: set[str]) -> dict[str, Any]:
    """A copy of a STIX object without the `whatoblock:` labels that are not in `keep`.

    OpenCTI puts the labels of an observable in `labels`, `x_opencti_labels`,
    `x_opencti_tags` or the `labels` of an extension: all are filtered. Other
    labels and properties stay, and `stix_object` is not changed.
    """

    def stale(value: Any) -> bool:
        return (
            isinstance(value, str)
            and value.startswith(LABEL_PREFIX)
            and value not in keep
        )

    copy = deepcopy(stix_object)
    extensions = copy.get("extensions")
    holders = [copy] + (
        [e for e in extensions.values() if isinstance(e, dict)]
        if isinstance(extensions, dict)
        else []
    )
    for holder in holders:
        for key in ("labels", "x_opencti_labels"):
            if isinstance(holder.get(key), list):
                holder[key] = [v for v in holder[key] if not stale(v)]
        if isinstance(holder.get("x_opencti_tags"), list):
            holder["x_opencti_tags"] = [
                t
                for t in holder["x_opencti_tags"]
                if not (isinstance(t, dict) and stale(t.get("value")))
            ]
    return copy


def evidence_reference(answer: IPAnswer) -> ExternalReference | None:
    if not answer.evidence_url:
        return None
    return ExternalReference(
        source_name="whatoblock",
        url=answer.evidence_url,
        description="Evidence behind the verdict on IP Intelligence",
    )


def build_observable(
    entity_type: str, value: str, answer: IPAnswer, labels: set[str]
) -> IPV4Address | IPV6Address:
    """The enriched address: same value (same id), with score, labels and the evidence link.

    No author and no marking: the observable keeps its own.
    """
    model = IPV6Address if entity_type.lower() == "ipv6-addr" else IPV4Address
    reference = evidence_reference(answer)
    return model(
        value=value,
        score=0 if answer.verdict == "known_service" else answer.score,
        labels=sorted(labels) or None,
        external_references=[reference] if reference else None,
    )


def _relationship(
    relationship_type: RelationshipType,
    source: BaseIdentifiedObject | Reference,
    target: BaseIdentifiedObject | Reference,
    author: OrganizationAuthor,
    markings: list[Reference],
) -> Relationship:
    return Relationship(
        type=relationship_type,
        source=source,
        target=target,
        author=author,
        markings=markings or None,
    )


def context_objects(
    entity: Reference,
    answer: IPAnswer,
    author: OrganizationAuthor,
    markings: list[Reference],
) -> list[BaseIdentifiedObject]:
    """AS, country and C2 sample hashes, each linked to the observable.

    They carry no marking: other sources share their ids. The relationships
    carry the markings of the observable.
    """
    objects: list[BaseIdentifiedObject] = []
    if answer.asn and answer.asn.number:
        autonomous_system = AutonomousSystem(
            number=answer.asn.number,
            name=answer.asn.name or f"AS{answer.asn.number}",
            author=author,
        )
        objects += [
            autonomous_system,
            _relationship(
                RelationshipType.BELONGS_TO, entity, autonomous_system, author, markings
            ),
        ]
    if answer.country:
        country = Country(name=answer.country, aliases=[answer.country])
        objects += [
            country,
            _relationship(
                RelationshipType.LOCATED_AT, entity, country, author, markings
            ),
        ]
    # The API lists a sample once for each C2 that served it.
    seen: set[str] = set()
    for sample in answer.c2.samples if answer.c2 else []:
        if not sample.sha256 or sample.sha256 in seen:
            continue
        seen.add(sample.sha256)
        hashes = {
            algorithm: value
            for algorithm, value in (
                (HashAlgorithm.SHA256, sample.sha256),
                (HashAlgorithm.SHA1, sample.sha1),
                (HashAlgorithm.MD5, sample.md5),
            )
            if value
        }
        sample_file = File(hashes=hashes, author=author)
        objects += [
            sample_file,
            _relationship(
                RelationshipType.RELATED_TO, entity, sample_file, author, markings
            ),
        ]
    return objects


def indicator_objects(
    entity: Reference,
    entity_type: str,
    value: str,
    answer: IPAnswer,
    author: OrganizationAuthor,
    markings: list[Reference],
    now: datetime,
) -> list[object]:
    """The indicator for the address, valid until the answer's `valid_until`, and its `based-on`.

    A `stix2` indicator: the SDK model has no confidence and no detection flag.
    """
    indicator_type, confidence = INDICATOR_TYPES[answer.verdict]
    pattern = pattern_for(entity_type, value)
    reference = evidence_reference(answer)
    indicator = stix2.Indicator(
        id=Indicator.generate_id(pattern),
        name=value,
        description=summary(answer),
        pattern=pattern,
        pattern_type="stix",
        valid_from=answer.last_seen or now,
        valid_until=answer.valid_until,
        indicator_types=[indicator_type],
        # One confidence per verdict: the score ranks addresses within a verdict
        # and is no confidence. See the README.
        confidence=confidence,  # noqa: VC504
        labels=[LABEL_PREFIX + answer.verdict],
        created_by_ref=author.id,
        object_marking_refs=[m.id for m in markings] or None,
        external_references=(
            [reference.to_stix2_object()] if reference is not None else None
        ),
        custom_properties={
            "x_opencti_score": answer.score,
            "x_opencti_main_observable_type": (
                "IPv6-Addr" if entity_type.lower() == "ipv6-addr" else "IPv4-Addr"
            ),
            "x_opencti_detection": answer.verdict == "malicious",
        },
    )
    return [
        indicator,
        _relationship(
            RelationshipType.BASED_ON,
            Reference(id=indicator.id),
            entity,
            author,
            markings,
        ),
    ]
