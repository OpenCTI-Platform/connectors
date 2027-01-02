"""Keep the text other sources put in the descriptions this connector sets.

An ingested description replaces the stored one, so the CSIS text goes under
its own heading and the rest of the stored description is sent back unchanged.
"""

import re
from typing import TYPE_CHECKING

from connectors_sdk.models import BaseIdentifiedObject, Indicator

if TYPE_CHECKING:
    from pycti import OpenCTIApiClient

SECTION_HEADING = "### CSIS"
# standard_id values per lookup query
LOOKUP_BATCH = 500


def strip_section(description: str | None) -> str:
    """Stored description without its CSIS section.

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
    """Text outside the stored CSIS section, then the CSIS section with `body`."""
    other = strip_section(stored)
    section = f"{SECTION_HEADING}\n\n{body}"
    return f"{other}\n\n{section}" if other else section


def stored_descriptions(
    api: "OpenCTIApiClient", objects: list[BaseIdentifiedObject]
) -> dict[str, str]:
    """Standard id -> description held in OpenCTI, for indicators and observables."""
    indicators = [obj.id for obj in objects if isinstance(obj, Indicator)]
    observables = [obj.id for obj in objects if not isinstance(obj, Indicator)]
    return {
        **_lookup(api.indicator, "description", indicators),
        # SCOs hold their description as x_opencti_description
        **_lookup(api.stix_cyber_observable, "x_opencti_description", observables),
    }


def _lookup(entity_api, field: str, ids: list[str]) -> dict[str, str]:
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
