"""Fakes shared by the tests: a small StixDataProvider and its settings."""

from datetime import datetime
from typing import Self

from pydantic import BaseModel, Field, SecretStr
from pydantic_settings import BaseSettings
from stix2 import Bundle, Identity
from stix2.v21.base import _STIXBase21

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator

NEXT_CURSOR = datetime(2026, 1, 1)


class FakeNative(BaseModel):
    id: str


class FakeSettings(BaseSettings):
    """Read from the environment by alias: FAKE_API_KEY is required."""

    api_key: SecretStr = Field(validation_alias="FAKE_API_KEY")
    label: str = Field(default="default", validation_alias="FAKE_LABEL")


class IdentityCreator(StixObjectCreator[FakeNative, Identity]):
    """One identity per element; fails, as a compulsory creator, for the ids it is given."""

    def __init__(self, failing: frozenset[str]) -> None:
        self.failing = failing

    def transform(self, item: FakeNative) -> list[Identity]:
        if item.id in self.failing:
            raise RuntimeError(f"transform failed for {item.id}")
        return [Identity(name=f"Fake {item.id}", identity_class="organization")]


class FakeProvider(StixDataProvider[FakeNative, FakeSettings, datetime]):
    """Canned ids, and scripted failures of the poll, the extract and the transform."""

    def __init__(
        self,
        settings: FakeSettings | None = None,
        ids: list[str] | None = None,
        failing_extract: frozenset[str] = frozenset(),
        failing_transform: frozenset[str] = frozenset(),
        fail_poll: bool = False,
    ) -> None:
        self.settings = settings
        self.ids = ids or []
        self.failing_extract = failing_extract
        self.failing_transform = failing_transform
        self.fail_poll = fail_poll
        self.cursors: list[datetime | None] = []
        self.extracted: list[str] = []

    @property
    def name(self) -> str:
        return "fake"

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        self.cursors.append(cursor)
        if self.fail_poll:
            raise RuntimeError("poll failed")
        return PollResult(ids=list(self.ids), next_cursor=NEXT_CURSOR)

    def extract(self, id: str) -> FakeNative:
        self.extracted.append(id)
        if id in self.failing_extract:
            raise RuntimeError(f"extract failed for {id}")
        return FakeNative(id=id)

    def get_object_creators(self) -> list[StixObjectCreator[FakeNative, _STIXBase21]]:
        return [IdentityCreator(self.failing_transform)]

    def add_relationships(self, data: FakeNative, bundle: Bundle) -> Bundle:
        return bundle

    @classmethod
    def from_settings(cls, config: FakeSettings) -> Self:
        return cls(config)

    @classmethod
    def get_settings_type(cls) -> type[FakeSettings]:
        return FakeSettings
