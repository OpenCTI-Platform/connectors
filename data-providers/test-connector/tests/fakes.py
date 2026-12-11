"""Fakes shared by the tests: a small StixDataProvider and its settings."""

from datetime import datetime
from typing import Self

from pydantic import BaseModel
from pydantic_settings import BaseSettings
from stix2 import Bundle
from stix2.v21.base import _STIXBase21

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator


class FakeNative(BaseModel):
    id: str


class FakeSettings(BaseSettings):
    pass


class FakeProvider(StixDataProvider[FakeNative, FakeSettings, datetime]):
    @property
    def name(self) -> str:
        return "fake"

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        return PollResult(ids=[], next_cursor=datetime(2026, 1, 1))

    def extract(self, id: str) -> FakeNative:
        return FakeNative(id=id)

    def get_object_creators(self) -> list[StixObjectCreator[FakeNative, _STIXBase21]]:
        return []

    def add_relationships(self, data: FakeNative, bundle: Bundle) -> Bundle:
        return bundle

    @classmethod
    def from_settings(cls, config: FakeSettings) -> Self:
        return cls()

    @classmethod
    def get_settings_type(cls) -> type[FakeSettings]:
        return FakeSettings
