"""Keep the text other sources put in the descriptions this connector sets.

An ingested description replaces the stored one, so the GTI text goes under its
own heading and the rest of the stored description is sent back unchanged.
Reports and notes are left as built: only GTI creates them.
"""

import json
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pycti import OpenCTIApiClient  # type: ignore

SECTION_HEADING = "### Google Threat Intelligence"
# standard_id values per lookup query
LOOKUP_BATCH = 500
# STIX type -> (OpenCTIApiClient entity attribute, description property)
_OBSERVABLE = ("stix_cyber_observable", "x_opencti_description")
DESCRIBED_TYPES = {
    "indicator": ("indicator", "description"),
    "ipv4-addr": _OBSERVABLE,
    "ipv6-addr": _OBSERVABLE,
    "domain-name": _OBSERVABLE,
    "url": _OBSERVABLE,
    "file": _OBSERVABLE,
    "attack-pattern": ("attack_pattern", "description"),
    "campaign": ("campaign", "description"),
    "identity": ("identity", "description"),
    "intrusion-set": ("intrusion_set", "description"),
    "location": ("location", "description"),
    "malware": ("malware", "description"),
    "tool": ("tool", "description"),
    "vulnerability": ("vulnerability", "description"),
}


def strip_section(description: str | None) -> str:
    """Stored description without its GTI section.

    The section runs from its heading to the next '### ' heading (another
    source's section) or the end.
    """
    kept: list[str] = []
    in_section = False
    for line in (description or "").strip().splitlines():
        if line.strip() == SECTION_HEADING:
            in_section = True
            continue
        if in_section and line.startswith("### "):
            in_section = False
        if not in_section:
            kept.append(line)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(kept)).strip()


def merge_section(stored: str | None, body: str) -> str:
    """Text outside the stored GTI section, then the GTI section with `body`.

    Stored paragraphs also found in `body` are dropped: descriptions written
    before the heading existed hold GTI's own text unheaded.
    """
    ours = set(_paragraphs(body))
    other = "\n\n".join(p for p in _paragraphs(strip_section(stored)) if p not in ours)
    section = f"{SECTION_HEADING}\n\n{body}"
    return f"{other}\n\n{section}" if other else section


def merge_stored_descriptions(
    api: "OpenCTIApiClient", items: list[Any]
) -> list[dict[str, Any]]:
    """Bundle items as dicts, descriptions merged with those in OpenCTI."""
    objects = [
        json.loads(item.serialize()) if hasattr(item, "serialize") else item
        for item in items
    ]
    described = [
        obj
        for obj in objects
        if isinstance(obj, dict)
        and obj.get("type") in DESCRIBED_TYPES
        and obj.get(DESCRIBED_TYPES[obj["type"]][1])
    ]
    ids: dict[tuple[str, str], list[str]] = {}
    for obj in described:
        ids.setdefault(DESCRIBED_TYPES[obj["type"]], []).append(obj["id"])
    stored: dict[str, str] = {}
    for (entity, field), entity_ids in ids.items():
        stored.update(_lookup(getattr(api, entity), field, entity_ids))
    for obj in described:
        field = DESCRIBED_TYPES[obj["type"]][1]
        obj[field] = merge_section(stored.get(obj["id"]), obj[field])
    return objects


def _paragraphs(text: str) -> list[str]:
    """Non-empty blank-line separated blocks, stripped."""
    return [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]


def _lookup(entity_api: Any, field: str, ids: list[str]) -> dict[str, str]:
    """Standard id -> `field` for the entities found, LOOKUP_BATCH ids per query."""
    stored: dict[str, str] = {}
    for i in range(0, len(ids), LOOKUP_BATCH):
        batch = ids[i : i + LOOKUP_BATCH]
        entities = entity_api.list(
            filters={
                "mode": "and",
                "filters": [{"key": "standard_id", "values": batch}],
                "filterGroups": [],
            },
            customAttributes=f"id standard_id {field}",
            first=len(batch),
            getAll=True,
        )
        for entity in entities or []:
            if entity.get(field):
                stored[entity["standard_id"]] = entity[field]
    return stored
