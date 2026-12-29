"""Transform of a native element into a STIX bundle, in two phases.

1. Objects: one ``StixObjectCreator`` per STIX object type of the stream. Each
   reads the native element and returns the objects of its type. Creators build
   no relationship and do not depend on each other.
2. Relationships: the provider's ``add_relationships`` receives the native
   element and the bundle of every created object, finds the objects it links
   in the bundle by STIX type and properties, and returns the bundle with the
   relationships added.

``StixDataProvider.transform`` runs both and returns one bundle: the created
objects and the relationships, with no header and no extension.

Every object is a ``stix2`` STIX 2.1 object. ``stix2`` ships no type
information, so mypy sees its classes as ``Any``.
"""

from abc import ABC, abstractmethod
from enum import Enum
from typing import Any, ClassVar, Generic, Literal, TypeVar

from stix2 import Filter, MemoryStore
from stix2.v21.base import _STIXBase21
from stix2.v21 import Bundle, Relationship

NativeDataModel = TypeVar("NativeDataModel")
StixObject = TypeVar("StixObject", bound=_STIXBase21, covariant=True)

LINK_MARKER_PREFIX = "link:"
"""Prefix of the temporary label an object creator sets to mark an object for the
relationship step: ``link:<relationship type>``. ``strip_link_markers`` removes
every label starting with it from the returned bundle."""


class LinkMarkers:
    """Builds the marker an object creator sets and the relationship step reads, so
    that both sides spell it the same way."""

    def link_marker(self, relationship_type: str) -> str:
        """``link:<relationship type>``, the label of an object linked by that type."""
        return f"{LINK_MARKER_PREFIX}{relationship_type}"


class Criticality(Enum):
    """What a failure of an object creator does."""

    COMPULSORY = "compulsory"
    """Its failure fails the whole element."""

    NICE_TO_HAVE = "nice_to_have"
    """Its failure is logged: it adds no object, the rest of the bundle is kept."""


class TransformError(Exception):
    """A compulsory object creator or ``add_relationships`` failed."""


class StixObjectCreator(LinkMarkers, ABC, Generic[NativeDataModel, StixObject]):
    """Extract the STIX objects of one type from the native element, without
    building relationships between them."""

    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    @abstractmethod
    def transform(self, item: NativeDataModel) -> list[StixObject]:
        """The STIX objects of the desired type present in ``item``."""


ActivityEnd = Literal["source", "target"]


class StixRelationshipCreator(LinkMarkers, ABC):
    def __init__(self, bundle: Bundle):
        """The bundle of objects created from the native element, to find the
        objects to link in it."""
        self.bundle = bundle
        self.store = MemoryStore(bundle)

    def get_relations_by_types(
        self,
        source_object_type: str,
        target_object_type: str,
        relationship_type: str,
        activity_from: ActivityEnd | None = None,
    ) -> list[Relationship]:
        """One ``relationship`` from each object of the source type to each object
        of the target type, never from an object to itself.

        Each relationship takes the ``created`` and ``modified`` of its source.
        With ``activity_from``, it takes the activity period of that end (see
        ``_relationship``). The relationships are returned, not added to the bundle."""
        sources = self.store.query([Filter("type", "=", source_object_type)])
        targets = self.store.query([Filter("type", "=", target_object_type)])
        return [
            self._relationship(source, target, relationship_type, activity_from)
            for source in sources
            for target in targets
            if source["id"] != target["id"]
        ]

    def get_relations_by_marker(
        self,
        source_object_type: str,
        target_object_type: str,
        relationship_type: str,
        marked_end: ActivityEnd,
        activity_from: ActivityEnd | None = None,
    ) -> list[Relationship]:
        """As ``get_relations_by_types``, but only between the objects whose
        ``marked_end`` carries the marker of ``relationship_type`` (``link:<relationship
        type>``, see ``link_marker``). The other end is selected by type alone, except
        when both ends share a type: then it is selected among the objects that do not
        carry the marker, so that two marked objects of that type are never linked to
        each other.

        An object without ``labels`` cannot carry the marker, so it is never linked."""
        marker = self.link_marker(relationship_type)
        same_type = source_object_type == target_object_type
        sources = self.store.query([Filter("type", "=", source_object_type)])
        targets = self.store.query([Filter("type", "=", target_object_type)])
        return [
            self._relationship(source, target, relationship_type, activity_from)
            for source in sources
            for target in targets
            if source["id"] != target["id"]
            and marker in (source if marked_end == "source" else target).get("labels", [])
            and not (same_type and marker in (target if marked_end == "source" else source).get("labels", []))
        ]

    def _relationship(
        self,
        source: _STIXBase21,
        target: _STIXBase21,
        relationship_type: str,
        activity_from: ActivityEnd | None,
    ) -> Relationship:
        """The relationship from ``source`` to ``target``. With ``activity_from``, the
        ``first_seen`` / ``last_seen`` of that end become ``start_time`` / ``stop_time``:
        an absent date is left out, and ``stop_time`` is left out when it is not after
        ``start_time`` (STIX 2.1 requires it to be after)."""
        activity: dict[str, Any] = {}
        if activity_from is not None:
            activity = self._activity_period(source if activity_from == "source" else target)
        return Relationship(
            relationship_type=relationship_type,
            source_ref=source["id"],
            target_ref=target["id"],
            created=source["created"], # Source of the relationship defines the creation date
            modified=source["modified"],
            **activity,
        )

    def _activity_period(self, end: _STIXBase21) -> dict[str, Any]:
        """``start_time`` and ``stop_time`` from the ``first_seen`` / ``last_seen`` of
        ``end``, the absent ones left out."""
        first_seen = end.get("first_seen")
        last_seen = end.get("last_seen")
        period: dict[str, Any] = {}
        if first_seen is not None:
            period["start_time"] = first_seen
        if last_seen is not None and (first_seen is None or last_seen > first_seen):
            period["stop_time"] = last_seen
        return period

    @abstractmethod
    def get_relationships(self) -> list[Relationship]:
        """ Return additional relationships for the bundle, based on the objects already present in it."""


def strip_link_markers(bundle: Bundle) -> Bundle:
    """``bundle`` with every ``link:`` label removed. Only the objects that hold one
    are rebuilt, with the same id, dates, custom properties and other labels: STIX
    objects are immutable and ``new_version`` cannot keep the same ``modified``.

    A label of the source starting with ``link:`` is removed too: the prefix is
    reserved for the markers (see ``LINK_MARKER_PREFIX``)."""
    objects: list[_STIXBase21] = []
    for stix_object in bundle.get("objects", []):
        labels = stix_object.get("labels", [])
        if not any(label.startswith(LINK_MARKER_PREFIX) for label in labels):
            objects.append(stix_object)
            continue
        properties = {key: value for key, value in stix_object.items() if key != "labels"}
        kept = [label for label in labels if not label.startswith(LINK_MARKER_PREFIX)]
        objects.append(
            type(stix_object)(**properties, labels=kept or None, allow_custom=True)
        )
    return Bundle(objects=objects, allow_custom=True)
