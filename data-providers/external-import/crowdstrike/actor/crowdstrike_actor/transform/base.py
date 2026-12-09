"""Base of the bundle steps: the context of the intrusion set (actor/builder.py:325 build).

A step loads the bundle in a ``stix2.MemoryStore``, finds the intrusion set,
lets the subclass add its objects (``add_context``) and returns the store's
objects as a new bundle. The objects it builds take the intrusion set's
``created`` and ``modified``.

The store deduplicates by id only: an object found in the bundle is reused
(queried before being built), and a relationship is added only when the store
holds none of the same type between the same objects.
"""

import re
from abc import abstractmethod
from collections.abc import Iterable
from typing import Any

from shared.transformer import BundleTransformer
from stix2 import Bundle, Filter, MemoryStore
from stix2.v21 import Relationship

INTRUSION_SET = "intrusion-set"


class IntrusionSetStep(BundleTransformer):
    """A bundle step adding objects around the intrusion set."""

    def convert(self, bundle: Bundle) -> Bundle:
        store = MemoryStore(bundle, allow_custom=True)  # x_temporary_* kept
        self.add_context(store, self._intrusion_set(store))
        return Bundle(objects=store.query(), allow_custom=True)

    @abstractmethod
    def add_context(self, store: MemoryStore, intrusion_set: Any) -> None:
        """Add the step's objects and relationships to ``store``."""

    @staticmethod
    def _intrusion_set(store: MemoryStore) -> Any:
        found = store.query([Filter("type", "=", INTRUSION_SET)])
        if not found:
            raise ValueError("The bundle holds no intrusion set")
        return found[0]

    @staticmethod
    def _dates(intrusion_set: Any) -> dict[str, Any]:
        """``created`` and ``modified`` of the objects built from the intrusion set."""
        return {"created": intrusion_set["created"], "modified": intrusion_set["modified"]}

    @staticmethod
    def _vocabulary_value(vocabulary: Iterable[str], *candidates: str | None) -> str | None:
        """The first candidate that, lowercased and hyphenated, is in the vocabulary."""
        allowed = set(vocabulary)
        for candidate in candidates:
            if candidate:
                value = re.sub(r"[^a-z0-9]+", "-", candidate.lower()).strip("-")
                if value in allowed:
                    return value
        return None

    def _link(
        self,
        store: MemoryStore,
        relationship_type: str,
        source: Any,
        target: Any,
        intrusion_set: Any,
        with_activity: bool = False,
    ) -> None:
        """Add a relationship dated like ``intrusion_set`` (utils:716), unless
        the store holds one of this type from ``source`` to ``target``."""
        existing = store.relationships(source, relationship_type, source_only=True)
        if any(relationship["target_ref"] == target["id"] for relationship in existing):
            return
        times: dict[str, Any] = {}
        if with_activity:
            times = {
                "start_time": intrusion_set.get("first_seen"),
                "stop_time": intrusion_set.get("last_seen"),
            }
        store.add(
            Relationship(
                relationship_type=relationship_type,
                source_ref=source["id"],
                target_ref=target["id"],
                **self._dates(intrusion_set),
                **{key: value for key, value in times.items() if value is not None},
            )
        )
