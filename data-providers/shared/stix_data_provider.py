import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property
from typing import Generic, Self

from pydantic import BaseModel
from pydantic_settings import BaseSettings
from stix2 import Bundle
from stix2.v21.base import _STIXBase21
from typing_extensions import TypeVar  # default= needs Python 3.13 in typing

from shared.config import load_config
from shared.mitre_attack_settings import MitreAttackSettings
from shared.mitre_attack_shared_memory_store import MitreAttackSharedStixMemoryStore
from shared.shared_memory_store import SharedStixMemoryStore
from shared.transformer import Criticality, StixObjectCreator, TransformError, strip_link_markers

LOGGER = logging.getLogger(__name__)

NativeDataModel = TypeVar("NativeDataModel", bound=BaseModel)
ProviderSettings = TypeVar("ProviderSettings", bound=BaseSettings)
# Position in the source: a date by default, anything Pydantic can serialize
# otherwise (an offset, an opaque marker, the list of ids already polled...).
Cursor = TypeVar("Cursor", default=datetime)


@dataclass(frozen=True)
class PollResult(Generic[Cursor]):
    """New ids found by a poll, and the cursor to start the next poll from."""

    ids: list[str]
    next_cursor: Cursor


class StixDataProvider(ABC, Generic[NativeDataModel, ProviderSettings, Cursor]):
    @property
    @abstractmethod
    def name(self) -> str:
        """Display name of the provider (source and stream), for the connector."""

    @cached_property
    def shared_stores(self) -> dict[str, SharedStixMemoryStore]:
        """Reference data shared by the providers, by name, for ``get_object_creators``.

        Built on the first access and kept on the instance, so a provider that never
        reads it loads nothing. ``"mitre_attack"`` is the MITRE ATT&CK enterprise bundle,
        read from its settings (URL or local file); a load failure raises here."""
        mitre_attack = MitreAttackSharedStixMemoryStore.from_settings(
            load_config(MitreAttackSettings)
        )
        return {"mitre_attack": mitre_attack}

    @abstractmethod
    def poll_new_ids(self, cursor: Cursor | None) -> PollResult[Cursor]:
        """Return the ids new since ``cursor`` (``None`` on the first run)."""

    @abstractmethod
    def extract(self, id: str) -> NativeDataModel:
        pass

    @abstractmethod
    def get_object_creators(
        self,
    ) -> list[StixObjectCreator[NativeDataModel, _STIXBase21]]:
        """The object creators of the stream, one per STIX object type."""

    @abstractmethod
    def add_relationships(self, data: NativeDataModel, bundle: Bundle) -> Bundle:
        """Return ``bundle`` with the relationships between its objects added.

        ``data`` is the native model: the objects alone do not say whether a
        family was used or developed, nor whether a country is an origin or a
        target."""

    def transform(self, data: NativeDataModel) -> Bundle:
        """Build the objects of every creator, then add their relationships.

        A compulsory creator that raises fails the element (``TransformError``);
        a nice-to-have one is logged and adds nothing."""
        objects: list[_STIXBase21] = []
        for creator in self.get_object_creators():
            name = type(creator).__name__
            try:
                objects.extend(creator.transform(data))
            except Exception as error:
                if creator.criticality is Criticality.COMPULSORY:
                    raise TransformError(f"Compulsory {name} failed") from error
                LOGGER.warning("Nice-to-have %s failed, skipped", name, exc_info=error)
        # Custom properties already on an object taken from a reference source (the
        # x_mitre_* of MITRE's patterns) are passed through; a creator never adds one.
        # Temporary link markers are removed last: the relationship step reads them.
        bundle = self.add_relationships(data, Bundle(objects=objects, allow_custom=True))
        return strip_link_markers(bundle)

    @classmethod
    @abstractmethod
    def from_settings(cls, config: ProviderSettings) -> Self:
        raise NotImplementedError

    @classmethod
    @abstractmethod
    def get_settings_type(cls) -> type[ProviderSettings]:
        """The settings class that ``from_settings`` takes, read without building."""
