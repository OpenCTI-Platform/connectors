"""Transform of a native element into a STIX bundle, in two phases.

1. Objects: one ``StixObjectCreator`` per STIX object type of the stream. Each
   reads the native element and returns the objects of its type. Creators build
   no relationship and do not depend on each other.
2. Relationships: the provider's ``add_relationships`` receives the native
   element and the bundle of every created object, finds the objects it links
   in the bundle by STIX type and properties, and returns the bundle with the
   relationships added.

``StixDataProvider.transform`` runs both and returns one bundle: the created
objects and the relationships, with no header. Objects reference the shared
extensions they use by id, without the shared identity nor the extension
definitions.

Every object is a ``stix2`` STIX 2.1 object. ``stix2`` ships no type
information, so mypy sees its classes as ``Any``.
"""

from abc import ABC, abstractmethod
from enum import Enum
from typing import ClassVar, Generic, TypeVar

from stix2.v21.base import _STIXBase21

NativeDataModel = TypeVar("NativeDataModel")
StixObject = TypeVar("StixObject", bound=_STIXBase21, covariant=True)


class Criticality(Enum):
    """What a failure of an object creator does."""

    COMPULSORY = "compulsory"
    """Its failure fails the whole element."""

    NICE_TO_HAVE = "nice_to_have"
    """Its failure is logged: it adds no object, the rest of the bundle is kept."""


class TransformError(Exception):
    """A compulsory object creator or ``add_relationships`` failed."""


class StixObjectCreator(ABC, Generic[NativeDataModel, StixObject]):
    """Extract the STIX objects of one type from the native element, without
    building relationships between them."""

    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    @abstractmethod
    def transform(self, item: NativeDataModel) -> list[StixObject]:
        """The STIX objects of the desired type present in ``item``."""
