"""Object creators that read reference data from a STIX memory store."""

from abc import ABC

from stix2 import MemoryStore

from shared.transformer import NativeDataModel, StixObject, StixObjectCreator


class MemoryStoreStixObjectCreator(
    StixObjectCreator[NativeDataModel, StixObject], ABC
):
    """A creator built with the memory store it reads, and never modifies.

    The store is loaded by its owner (a shared store); this creator only queries it."""

    def __init__(self, store: MemoryStore) -> None:
        self._store = store
