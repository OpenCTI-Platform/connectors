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

Every object is a ``stix2`` STIX 2.1 object: the main object a domain object
or an observable, the others any ``stix2.v21`` object, the links
``Relationship``. ``stix2`` ships no type information, so mypy sees its classes
as ``Any``: ``Transform`` checks the types of what each part returns.
"""

import logging
from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator, Mapping, Sequence
from enum import Enum
from typing import Any, ClassVar, Generic, TypeAlias, TypeVar

from stix2 import Bundle
from stix2.v21 import Relationship
from stix2.v21.base import _DomainObject, _Observable, _RelationshipObject, _STIXBase21

from shared.stix_extensions import ALL_EXTENSIONS, SharedExtension, bundle_header

LOGGER = logging.getLogger(__name__)

NativeDataModel = TypeVar("NativeDataModel")
StixObject = TypeVar("StixObject", bound=_STIXBase21)
S = TypeVar("S", bound=_STIXBase21)

MainObject: TypeAlias = _DomainObject | _Observable
"""What the main object of an element can be: a STIX domain object or observable."""


class Criticality(Enum):
    """What a failure of an object transformer or a link rule does."""

    COMPULSORY = "compulsory"
    """Its failure fails the whole element."""

    NICE_TO_HAVE = "nice_to_have"
    """Its failure is logged: it adds nothing, the rest of the bundle is kept."""


class ObjectTransformer(ABC, Generic[NativeDataModel, StixObject]):
    """Build the objects of one STIX type from a native element."""

    stix_type: ClassVar[type[_STIXBase21]]
    """The ``stix2.v21`` class of the objects built, their key in ``StixObjects``."""

    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    @abstractmethod
    def transform(self, item: NativeDataModel) -> Mapping[str, StixObject]:
        """The objects of ``item``, each built once, keyed by their native key."""


class StixObjects:
    """The objects of phase 1: the main object, the others by type and native key."""

    def __init__(
        self,
        main: MainObject,
        objects: Mapping[type[_STIXBase21], Mapping[str, _STIXBase21]],
    ) -> None:
        self.main = main
        self._objects = objects

    def of(self, stix_type: type[S]) -> Mapping[str, S]:
        """Objects of ``stix_type`` by native key; empty when none was built."""
        return self._objects.get(stix_type, {})

    def get(self, stix_type: type[S], key: str | None) -> S | None:
        """The object of ``stix_type`` built for ``key``, if any."""
        if key is None:
            return None
        return self.of(stix_type).get(key)

    def __iter__(self) -> Iterator[_STIXBase21]:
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
        main: ObjectTransformer[NativeDataModel, MainObject],
        objects: Sequence[ObjectTransformer[NativeDataModel, _STIXBase21]] = (),
        links: Sequence[LinkTransformer[NativeDataModel]] = (),
        extensions: Iterable[SharedExtension] = ALL_EXTENSIONS,
    ) -> None:
        if not self._is_stix_class(main.stix_type, (_DomainObject, _Observable)):
            raise TypeError(
                f"{type(main).__name__}: the main object must be a stix2 SDO or observable"
            )
        for transformer in objects:
            stix_type = transformer.stix_type
            if not self._is_stix_class(stix_type, (_STIXBase21,)) or issubclass(
                stix_type, _RelationshipObject
            ):
                raise TypeError(
                    f"{type(transformer).__name__}: stix_type must be a stix2.v21 object class,"
                    " not a relationship"
                )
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

    def _main(self, item: NativeDataModel) -> MainObject:
        """The main object: always compulsory, exactly one."""
        name = type(self.main).__name__
        try:
            built = self._built(self.main, item)
        except Exception as error:
            raise TransformError(f"Main object transformer {name} failed") from error
        if len(built) != 1:
            raise TransformError(f"Main object transformer {name} built {len(built)} objects")
        main: MainObject = next(iter(built.values()))
        return main

    def _objects(self, item: NativeDataModel) -> dict[type[_STIXBase21], Mapping[str, _STIXBase21]]:
        built: dict[type[_STIXBase21], Mapping[str, _STIXBase21]] = {}
        for transformer in self.objects:
            try:
                built[transformer.stix_type] = self._built(transformer, item)
            except Exception as error:
                self._failed(transformer, transformer.criticality, error)
        return built

    def _relationships(self, item: NativeDataModel, objects: StixObjects) -> list[Relationship]:
        relationships: list[Relationship] = []
        for link in self.links:
            try:
                built = link.transform(item, objects)
                wrong = [r for r in built if not isinstance(r, Relationship)]
                if wrong:
                    raise TypeError(
                        f"{type(link).__name__} returned {type(wrong[0]).__name__}"
                        " instead of a Relationship"
                    )
                relationships.extend(built)
            except Exception as error:
                self._failed(link, link.criticality, error)
        return relationships

    def _built(
        self, transformer: ObjectTransformer[NativeDataModel, Any], item: NativeDataModel
    ) -> dict[str, Any]:
        """The objects of ``transformer``, each an instance of its ``stix_type``."""
        built = dict(transformer.transform(item))
        for obj in built.values():
            if not isinstance(obj, transformer.stix_type):
                raise TypeError(
                    f"{type(transformer).__name__} returned {type(obj).__name__},"
                    f" not {transformer.stix_type.__name__}"
                )
        return built

    def _is_stix_class(self, stix_type: Any, bases: tuple[type, ...]) -> bool:
        return isinstance(stix_type, type) and issubclass(stix_type, bases)

    def _failed(self, part: object, criticality: Criticality, error: Exception) -> None:
        name = type(part).__name__
        if criticality is Criticality.COMPULSORY:
            raise TransformError(f"Compulsory {name} failed") from error
        LOGGER.warning("Nice-to-have %s failed, skipped", name, exc_info=error)

    def _check_references(self, data: list[_STIXBase21]) -> None:
        """Every relationship links objects of the bundle: a rule bug otherwise."""
        ids = {obj["id"] for obj in data}
        for obj in data:
            if obj["type"] != "relationship":
                continue
            for ref in (obj["source_ref"], obj["target_ref"]):
                if ref not in ids:
                    raise TransformError(f"Relationship {obj['id']} refers to {ref}, not built")

    def _extensions_used(self, data: list[_STIXBase21]) -> list[SharedExtension]:
        """The shared extensions the objects carry, in order of first use."""
        used: dict[str, SharedExtension] = {}
        for obj in data:
            for extension_id in obj.get("extensions") or {}:
                if extension_id in self.extensions:
                    used.setdefault(extension_id, self.extensions[extension_id])
        return list(used.values())
