"""Keep the text other sources put in the IOC descriptions this connector sets.

An ingested description replaces the stored one, so the GTI text goes under its
own heading and the rest of the stored description is sent back unchanged.
Only indicators and observables are merged: GTI is the source of the other
entities it describes.
"""

import json
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pycti import OpenCTIApiClient  # type: ignore

SECTION_HEADING = "### Google Threat Intelligence"
# standard_id values per lookup query
LOOKUP_BATCH = 500
# STIX type -> description property; SCOs hold it as x_opencti_description
DESCRIPTION_KEYS = {
    "indicator": "description",
    "ipv4-addr": "x_opencti_description",
    "ipv6-addr": "x_opencti_description",
    "domain-name": "x_opencti_description",
    "url": "x_opencti_description",
    "file": "x_opencti_description",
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
    """Text outside the stored GTI section, then the GTI section with `body`."""
    other = strip_section(stored)
    section = f"{SECTION_HEADING}\n\n{body}"
    return f"{other}\n\n{section}" if other else section


def merge_stored_descriptions(
    api: "OpenCTIApiClient", items: list[Any]
) -> list[dict[str, Any]]:
    """Bundle items as dicts, IOC descriptions merged with those in OpenCTI."""
    objects = [
        json.loads(item.serialize()) if hasattr(item, "serialize") else item
        for item in items
    ]
    described = [
        obj
        for obj in objects
        if isinstance(obj, dict) and obj.get(DESCRIPTION_KEYS.get(obj.get("type"), ""))
    ]
    indicators = [obj["id"] for obj in described if obj["type"] == "indicator"]
    observables = [obj["id"] for obj in described if obj["type"] != "indicator"]
    stored = {
        **_lookup(api.indicator, "description", indicators),
        **_lookup(api.stix_cyber_observable, "x_opencti_description", observables),
    }
    for obj in described:
        key = DESCRIPTION_KEYS[obj["type"]]
        obj[key] = merge_section(stored.get(obj["id"]), obj[key])
    return objects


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
