"""Express merges, alias removals and confidence changes as bundle items.

OpenCTI workers run an item that carries ``opencti_operation`` instead of
importing it. The connector never changes OpenCTI directly: the worker does,
with the rights and the max confidence of the connector user.
"""

from typing import Any
from uuid import uuid4

from connector.reconcile import AliasRemoval, Merge, OpenCTIEntity, Resolution
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from connectors_sdk.models.enums import ExtensionDefinitionId

STIX_TYPES = {
    "intrusion-sets": "intrusion-set",
    "malware": "malware",
    "tools": "tool",
    "campaigns": "campaign",
}


def to_operations(resolution: Resolution, object_type: str) -> list[dict[str, Any]]:
    """Return the operations of a resolution: alias removals first, then merges."""
    stix_type = STIX_TYPES[object_type]
    return [
        *(_alias_removal(removal, stix_type) for removal in resolution.removals),
        *(_merge(merge, stix_type) for merge in resolution.merges),
    ]


def raise_confidence(
    entity: OpenCTIEntity,
    object_type: str,
    level: int,
    author: OrganizationAuthor,
    marking: TLPMarking,
) -> dict[str, Any]:
    """Return the operation that sets the confidence of an updated entity.

    OpenCTI keeps the confidence of an existing entity when an import updates it.
    A source with a lower confidence than RST could then overwrite the update.

    It must run after the import of the object: OpenCTI changes the author only if
    the confidence of the import is higher. Workers start with the items that have
    the fewest references, so this one has the references of an imported object.
    """
    return _operation(
        entity,
        STIX_TYPES[object_type],
        created_by_ref=author.id,
        object_marking_refs=[marking.id],
        opencti_operation="patch",
        opencti_field_patch=[{"key": "confidence", "value": [level]}],
    )


def _operation(entity: OpenCTIEntity, stix_type: str, **values: Any) -> dict[str, Any]:
    return {
        # Not the id of the entity: OpenCTI keeps one item per id in a bundle, and
        # the same entity is imported later in this bundle.
        "id": f"{stix_type}--{uuid4()}",
        "type": stix_type,
        "spec_version": "2.1",
        "extensions": {
            ExtensionDefinitionId.OCTI.value: {
                "extension_type": "property-extension",
                "id": entity.id,
            }
        },
        **values,
    }


def _alias_removal(removal: AliasRemoval, stix_type: str) -> dict[str, Any]:
    patch: list[dict[str, Any]] = [
        {"key": "aliases", "value": list(removal.aliases), "operation": "remove"}
    ]
    if removal.new_name:
        patch.insert(0, {"key": "name", "value": [removal.new_name]})
    return _operation(
        removal.entity,
        stix_type,
        opencti_operation="patch",
        opencti_field_patch=patch,
    )


def _merge(merge: Merge, stix_type: str) -> dict[str, Any]:
    return _operation(
        merge.target,
        stix_type,
        opencti_operation="merge",
        merge_target_id=merge.target.id,
        merge_source_ids=[source.id for source in merge.sources],
    )
