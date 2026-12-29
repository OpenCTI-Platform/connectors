"""Read-only STIX reference data shared by the data providers."""

from abc import ABC, abstractmethod

from stix2 import Bundle, MemoryStore


class SharedStixMemoryStore(ABC):
    """A set of STIX reference objects held in a ``stix2.MemoryStore``."""

    def __init__(self, bundle: Bundle | None = None) -> None:
        self._store = MemoryStore(stix_data=bundle) if bundle is not None else MemoryStore()

    @abstractmethod
    def get_store(self) -> MemoryStore:
        """Return the Stix2 MemoryStore containing the shared objects"""
