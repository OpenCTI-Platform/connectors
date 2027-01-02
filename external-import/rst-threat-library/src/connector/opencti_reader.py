"""Read-only access to OpenCTI, used only when ``merge_split`` is enabled.

The connector must know which entities already own a name before it imports.
This is the only module that uses ``helper.api``, and it never writes.
"""

from collections.abc import Iterable, Iterator

from connector.reconcile import OpenCTIEntity
from pycti import OpenCTIConnectorHelper

# Number of names searched by one query.
NAMES_PER_QUERY = 200

ENTITY_TYPES = {
    "intrusion-sets": "Intrusion-Set",
    "malware": "Malware",
    "tools": "Tool",
    "campaigns": "Campaign",
}

_ATTRIBUTES = """
    id
    entity_type
    confidence
    createdBy { ... on Identity { id standard_id } }
    objectLabel { value }
    ... on IntrusionSet { name aliases }
    ... on Malware { name aliases }
    ... on Tool { name aliases }
    ... on Campaign { name aliases }
"""

_CONFIDENCE_QUERY = """
    query ConnectorConfidence {
        me {
            effective_confidence_level {
                max_confidence
                overrides { entity_type max_confidence }
            }
        }
    }
"""


class OpenCTIReader:
    """Find the entities that own given names."""

    def __init__(self, helper: OpenCTIConnectorHelper) -> None:
        """Initialize the reader with the connector helper."""
        self._api = helper.api

    def max_confidence(self, object_type: str) -> int:
        """Return the max confidence of the connector user for an object type."""
        level = self._api.query(_CONFIDENCE_QUERY)["data"]["me"][
            "effective_confidence_level"
        ]
        if not level:
            return 0
        for override in level["overrides"] or []:
            if override["entity_type"] == ENTITY_TYPES[object_type]:
                return int(override["max_confidence"])
        return int(level["max_confidence"])

    def find(self, object_type: str, names: Iterable[str]) -> list[OpenCTIEntity]:
        """Return the entities whose name or alias is one of the given names.

        API errors are not caught: importing without knowing the existing
        entities would give the wrong result this lookup is meant to avoid.
        """
        found: dict[str, OpenCTIEntity] = {}
        for batch in _batches(sorted(set(names))):
            nodes = self._api.stix_domain_object.list(
                types=[ENTITY_TYPES[object_type]],
                filters={
                    "mode": "and",
                    "filters": [{"key": ["name", "aliases"], "values": batch}],
                    "filterGroups": [],
                },
                customAttributes=_ATTRIBUTES,
                first=500,
                getAll=True,  # All the pages of this filtered query only.
            )
            for node in nodes:
                found[node["id"]] = _to_entity(node)
        return list(found.values())


def _batches(names: list[str]) -> Iterator[list[str]]:
    for start in range(0, len(names), NAMES_PER_QUERY):
        yield names[start : start + NAMES_PER_QUERY]


def _to_entity(node: dict) -> OpenCTIEntity:
    return OpenCTIEntity(
        id=node["id"],
        name=node["name"],
        aliases=tuple(node.get("aliases") or ()),
        confidence_level=node.get("confidence") or 0,
        labels=frozenset(label["value"] for label in node.get("objectLabel") or []),
        author_id=(node.get("createdBy") or {}).get("standard_id"),
    )
