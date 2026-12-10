"""Transform of a native element into a STIX bundle, in two phases.

1. Objects: the main object of the element, then one ``ObjectTransformer`` per
   other STIX type. Each reads the native element and returns its objects
   keyed by their native key (family name, country slug...). They build no
   relationship and do not depend on each other.
2. Links: one ``LinkTransformer`` per pair of object types. Each reads the
   native element and the objects of phase 1, looked up by native key, and
   returns the relationships between them.

``Transform.run`` returns one bundle: the shared identity and the definitions
of the shared extensions the objects use, the main object, the other objects
and the relationships.
"""

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator, Mapping, Sequence
from enum import Enum
from typing import Any, ClassVar, Generic, TypeVar

from stix2 import Bundle
from stix2.v21 import Relationship

from shared.stix_extensions import ALL_EXTENSIONS, SharedExtension, bundle_header

LOGGER = logging.getLogger(__name__)

NativeDataModel = TypeVar("NativeDataModel")
StixObject = TypeVar("StixObject")
T = TypeVar("T")


class Criticality(Enum):
    """What a failure of an object transformer or a link rule does."""

    COMPULSORY = "compulsory"
    """Its failure fails the whole element."""

    NICE_TO_HAVE = "nice_to_have"
    """Its failure is logged: it adds nothing, the rest of the bundle is kept."""


class ObjectTransformer(ABC, Generic[NativeDataModel, StixObject]):
    """Build the objects of one STIX type from a native element."""

    stix_type: ClassVar[type[Any]]
    """The ``stix2`` class of the objects built, their key in ``StixObjects``."""

    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    @abstractmethod
    def transform(self, item: NativeDataModel) -> Mapping[str, StixObject]:
        """The objects of ``item``, each built once, keyed by their native key."""


class StixObjects:
    """The objects of phase 1: the main object, the others by type and native key."""

    def __init__(self, main: Any, objects: Mapping[type[Any], Mapping[str, Any]]) -> None:
        self.main = main
        self._objects = objects

    def of(self, stix_type: type[T]) -> Mapping[str, T]:
        """Objects of ``stix_type`` by native key; empty when none was built."""
        return self._objects.get(stix_type, {})

    def get(self, stix_type: type[T], key: str | None) -> T | None:
        """The object of ``stix_type`` built for ``key``, if any."""
        if key is None:
            return None
        return self.of(stix_type).get(key)

    def __iter__(self) -> Iterator[Any]:
        """The main object, then the other objects, in build order."""
        yield self.main
        for objects in self._objects.values():
            yield from objects.values()


class LinkTransformer(ABC, Generic[NativeDataModel]):
    """Build the relationships between two object types of a native element."""

    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    @abstractmethod
    def transform(self, item: NativeDataModel, objects: StixObjects) -> list[Relationship]:
        """Relationships stated by ``item``, between objects of ``objects``."""


class TransformError(Exception):
    """The main object, a compulsory part or the bundle consistency failed."""


class Transform(Generic[NativeDataModel]):
    """Build the main object, the other objects, then the relationships."""

    def __init__(
        self,
        main: ObjectTransformer[NativeDataModel, Any],
        objects: Sequence[ObjectTransformer[NativeDataModel, Any]] = (),
        links: Sequence[LinkTransformer[NativeDataModel]] = (),
        extensions: Iterable[SharedExtension] = ALL_EXTENSIONS,
    ) -> None:
        types = [transformer.stix_type for transformer in objects]
        duplicates = sorted({t.__name__ for t in types if types.count(t) > 1})
        if duplicates:
            raise ValueError(f"Several object transformers build {', '.join(duplicates)}")
        self.main = main
        self.objects = objects
        self.links = links
        self.extensions = {extension.id: extension for extension in extensions}

    def run(self, item: NativeDataModel) -> Bundle:
        objects = StixObjects(self._main(item), self._objects(item))
        relationships = self._relationships(item, objects)
        data = [*objects, *relationships]
        self._check_references(data)
        return Bundle(objects=[*bundle_header(self._extensions_used(data)), *data])

    def _main(self, item: NativeDataModel) -> Any:
        """The main object: always compulsory, exactly one."""
        name = type(self.main).__name__
        try:
            built = self.main.transform(item)
        except Exception as error:
            raise TransformError(f"Main object transformer {name} failed") from error
        if len(built) != 1:
            raise TransformError(f"Main object transformer {name} built {len(built)} objects")
        return next(iter(built.values()))

    def _objects(self, item: NativeDataModel) -> dict[type[Any], Mapping[str, Any]]:
        built: dict[type[Any], Mapping[str, Any]] = {}
        for transformer in self.objects:
            try:
                built[transformer.stix_type] = dict(transformer.transform(item))
            except Exception as error:
                self._failed(transformer, transformer.criticality, error)
        return built

    def _relationships(self, item: NativeDataModel, objects: StixObjects) -> list[Relationship]:
        relationships: list[Relationship] = []
        for link in self.links:
            try:
                relationships.extend(link.transform(item, objects))
            except Exception as error:
                self._failed(link, link.criticality, error)
        return relationships

    def _failed(self, part: object, criticality: Criticality, error: Exception) -> None:
        name = type(part).__name__
        if criticality is Criticality.COMPULSORY:
            raise TransformError(f"Compulsory {name} failed") from error
        LOGGER.warning("Nice-to-have %s failed, skipped", name, exc_info=error)

    def _check_references(self, data: list[Any]) -> None:
        """Every relationship links objects of the bundle: a rule bug otherwise."""
        ids = {obj["id"] for obj in data}
        for obj in data:
            if obj["type"] != "relationship":
                continue
            for ref in (obj["source_ref"], obj["target_ref"]):
                if ref not in ids:
                    raise TransformError(f"Relationship {obj['id']} refers to {ref}, not built")

    def _extensions_used(self, data: list[Any]) -> list[SharedExtension]:
        """The shared extensions the objects carry, in order of first use."""
        used: dict[str, SharedExtension] = {}
        for obj in data:
            for extension_id in obj.get("extensions") or {}:
                if extension_id in self.extensions:
                    used.setdefault(extension_id, self.extensions[extension_id])
        return list(used.values())
