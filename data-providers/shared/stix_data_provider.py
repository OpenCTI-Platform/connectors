from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Generic, Self

from pydantic import BaseModel
from pydantic_settings import BaseSettings
from stix2 import Bundle
from typing_extensions import TypeVar  # default= needs Python 3.13 in typing

from shared.transformer import Transform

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

    @abstractmethod
    def poll_new_ids(self, cursor: Cursor | None) -> PollResult[Cursor]:
        """Return the ids new since ``cursor`` (``None`` on the first run)."""

    @abstractmethod
    def extract(self, id: str) -> NativeDataModel:
        pass

    @abstractmethod
    def transformer(self) -> Transform[NativeDataModel]:
        """Return the object transformers and link rules turning a native model
        into a STIX bundle."""

    def transform(self, data: NativeDataModel) -> Bundle:
        return self.transformer().run(data)

    @classmethod
    @abstractmethod
    def from_settings(cls, config: ProviderSettings) -> Self:
        raise NotImplementedError
