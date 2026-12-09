"""Shared STIX 2.1 extensions: one per concept STIX cannot express.

Every extension is neutral (no OpenCTI nor provider vocabulary), has a fixed
``extension-definition`` id, and is registered with the ``stix2`` custom
decorators, so that ``stix2`` itself checks its properties and no
``allow_custom`` is needed:

- property extensions with ``CustomExtension``;
- new observable types with ``CustomObservable(..., extension_name=<id>)``;
- new domain object types with ``CustomObject(..., extension_name=<id>)``.

The ``extension-definition`` objects are created by one shared identity. A
transform puts in its bundle that identity and the definitions of the
extensions it uses (``bundle_header``).
"""

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from stix2 import properties as p
from stix2.base import _STIXBase
from stix2.v21 import ExtensionDefinition, Identity

# Date of the first version of every shared definition: fixed, so that the
# definitions are identical in every bundle.
DEFINITIONS_DATE = datetime(2026, 12, 9, tzinfo=UTC)

SHARED_IDENTITY = Identity(
    id="identity--1aa56ba5-6f6f-41a4-a2af-ba4219bb5cbf",
    name="STIX data providers",
    description="Author of the STIX extensions shared by the data providers.",
    identity_class="system",
    created=DEFINITIONS_DATE,
    modified=DEFINITIONS_DATE,
)


class ExtensionType(StrEnum):
    PROPERTY_EXTENSION = "property-extension"
    NEW_SCO = "new-sco"
    NEW_SDO = "new-sdo"


PropertySpec = Sequence[tuple[str, p.Property]]


@dataclass(frozen=True)
class SharedExtension:
    """A shared extension: its definition and the properties it carries."""

    id: str
    name: str
    description: str
    extension_type: ExtensionType
    properties: PropertySpec
    version: str = "1.0.0"
    # For new types: the STIX type of the objects the extension defines.
    object_type: str | None = None
    # The x_opencti_* properties or OpenCTI types this extension replaces,
    # for the documentation and the downstream conversion only.
    replaces: tuple[str, ...] = field(default=())

    def json_schema(self) -> dict[str, Any]:
        """JSON schema of the properties the extension adds."""
        props = {name: _schema_of(prop) for name, prop in self.properties}
        required = [name for name, prop in self.properties if prop.required]
        schema: dict[str, Any] = {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": self.name,
            "description": self.description,
            "type": "object",
            "properties": props,
        }
        if required:
            schema["required"] = required
        return schema

    def definition(self) -> ExtensionDefinition:
        """The ``extension-definition`` object, created by the shared identity."""
        return ExtensionDefinition(
            id=self.id,
            created_by_ref=SHARED_IDENTITY.id,
            created=DEFINITIONS_DATE,
            modified=DEFINITIONS_DATE,
            name=self.name,
            description=self.description,
            schema=json.dumps(self.json_schema(), sort_keys=True),
            version=self.version,
            extension_types=[self.extension_type.value],
        )


def bundle_header(extensions: Iterable[SharedExtension]) -> list[Any]:
    """The shared identity and the definitions of ``extensions``, once each.

    A transform puts these objects in its bundle, before the data objects.
    """
    unique = {extension.id: extension for extension in extensions}
    if not unique:
        return []
    return [SHARED_IDENTITY, *(ext.definition() for ext in unique.values())]


def _schema_of(prop: Any) -> dict[str, Any]:
    """JSON schema of one ``stix2`` property, as serialized by ``stix2``.

    ``prop`` is a property, or an embedded ``stix2`` class (the content of a
    list of external references, for instance).
    """
    if isinstance(prop, type) and issubclass(prop, _STIXBase):
        return _object_schema(getattr(prop, "_properties"))
    if isinstance(prop, p.ListProperty):
        return {"type": "array", "items": _schema_of(prop.contained)}
    if isinstance(prop, p.IntegerProperty):
        return _bounded({"type": "integer"}, prop.min, prop.max)
    if isinstance(prop, p.FloatProperty):
        return _bounded({"type": "number"}, prop.min, prop.max)
    if isinstance(prop, p.BooleanProperty):
        return {"type": "boolean"}
    if isinstance(prop, p.TimestampProperty):
        return {"type": "string", "format": "date-time"}
    if isinstance(prop, p.EnumProperty):
        return {"type": "string", "enum": list(prop.allowed)}
    if isinstance(prop, p.ReferenceProperty):
        return {"type": "string", "pattern": "^[a-z0-9-]+--[0-9a-f-]{36}$"}
    if isinstance(prop, p.BinaryProperty):
        return {"type": "string", "contentEncoding": "base64"}
    if isinstance(prop, p.EmbeddedObjectProperty):
        return _object_schema(getattr(prop.type, "_properties"))
    if isinstance(prop, p.HashesProperty):
        return {"type": "object", "additionalProperties": {"type": "string"}}
    if isinstance(prop, p.StringProperty):
        return {"type": "string"}
    raise TypeError(f"No JSON schema for {type(prop).__name__}")


def _object_schema(embedded: dict[str, p.Property]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {name: _schema_of(sub) for name, sub in embedded.items()},
        "required": [name for name, sub in embedded.items() if sub.required],
    }


def _bounded(schema: dict[str, Any], minimum: Any, maximum: Any) -> dict[str, Any]:
    if minimum is not None:
        schema["minimum"] = minimum
    if maximum is not None:
        schema["maximum"] = maximum
    return schema
