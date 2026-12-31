"""The markings of the observable, and what they allow.

An enrichment message holds the observable twice: as it is stored in OpenCTI, and
as a STIX object. In a playbook the STIX object comes from the bundle of the
previous step, so its markings can differ from the stored ones. The SDK compares
the stored TLP with `max_tlp`; this module reads both sides.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from connectors_sdk import EnrichmentMessage
from connectors_sdk.models import TLPMarking
from connectors_sdk.models.enums import TLPLevel

# Rank of the TLP levels (`TLPLevel` values), the least restrictive first.
TLP_RANK = {"clear": 0, "white": 0, "green": 1, "amber": 2, "amber+strict": 3, "red": 4}
TLP_BY_ID = {TLPMarking(level=level).id: level.value for level in TLPLevel}


class UnknownMarkingError(Exception):
    """A marking of the observable is only an id: nothing says what it restricts."""


@dataclass(frozen=True)
class SourceMarkings:
    """The markings of the observable, stored and received together.

    Attributes:
        tlp_levels: Every TLP, as written in its marking.
        other_ids: The STIX ids of the markings that are not a TLP.
        definitions: Those of `other_ids` that are stored in OpenCTI, as STIX objects.
            They must be sent with the note: a reference to a marking the bundle does
            not hold is dropped. They also replace the ones of the received bundle,
            where pycti writes `PAP:GREEN` as `pap:green`: sent back like that, it
            would rename the marking in OpenCTI.
    """

    tlp_levels: list[str]
    other_ids: list[str]
    definitions: list[dict[str, Any]]


def strictest_tlp(configured: str, source_levels: Iterable[str]) -> str:
    """The most restrictive of the configured TLP and the TLPs of the observable.

    Raises:
        ValueError: If a level is not one of the standard ones.
    """
    levels = [configured, *(TLPLevel(level).value for level in source_levels)]
    return max(levels, key=TLP_RANK.__getitem__)


def _received_definition(marking: dict[str, Any]) -> tuple[str, str]:
    """The type and the text of a STIX marking definition, in the forms OpenCTI reads."""
    kind = str(
        marking.get("x_opencti_definition_type") or marking.get("definition_type") or ""
    )
    content = marking.get("definition")
    if isinstance(content, dict):
        content = content.get(kind.lower())
    text = str(
        marking.get("x_opencti_definition") or content or marking.get("name") or ""
    )
    return kind or text.partition(":")[0], text


def _tlp(kind: str, text: str) -> str | None:
    """The TLP a marking stands for, `None` when it is another kind of marking."""
    is_tlp = kind.upper() == "TLP" or text.upper().startswith("TLP:")
    return text if is_tlp else None


def _stored_as_stix(marking: dict[str, Any]) -> dict[str, Any]:
    """A stored marking as a STIX object, in the form OpenCTI reads it back."""
    stix = {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": marking["standard_id"],
        "definition_type": "statement",
        "definition": {"statement": "custom"},
        "x_opencti_definition_type": marking["definition_type"],
        "x_opencti_definition": marking["definition"],
    }
    for name in ("x_opencti_order", "x_opencti_color"):
        if marking.get(name) is not None:
            stix[name] = marking[name]
    return stix


def source_markings(message: EnrichmentMessage) -> SourceMarkings:
    """Read the markings of the observable from OpenCTI and from the received bundle.

    Raises:
        UnknownMarkingError: If the meaning of a marking cannot be found.
    """
    tlp_levels = list(message.enrichment_entity.tlp_levels)
    other_ids: list[str] = []
    definitions: list[dict[str, Any]] = []

    stored = {
        marking.get("standard_id"): marking
        for marking in getattr(message.enrichment_entity, "objectMarking", None) or []
        if marking.get("definition_type") != "TLP"
    }
    received = {
        item["id"]: item
        for item in message.stix_objects
        if item.get("type") == "marking-definition"
    }
    references = getattr(message.stix_entity, "object_marking_refs", None) or []
    for marking_id in dict.fromkeys([*references, *stored]):
        if marking_id in TLP_BY_ID:
            tlp_levels.append(TLP_BY_ID[marking_id])
            continue
        if marking_id in stored:
            marking = stored[marking_id]
            kind = marking.get("definition_type") or ""
            text = marking.get("definition") or ""
        else:
            kind, text = _received_definition(received.get(marking_id, {}))
        if not marking_id or not text:
            raise UnknownMarkingError
        tlp = _tlp(kind, text)
        if tlp is not None:
            tlp_levels.append(tlp)
            continue
        other_ids.append(marking_id)
        if marking_id in stored:
            definitions.append(_stored_as_stix(stored[marking_id]))
    return SourceMarkings(tlp_levels, other_ids, definitions)
