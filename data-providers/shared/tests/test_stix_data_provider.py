"""Contract: a provider must declare its settings type to be instantiable."""

from datetime import datetime
from typing import Any, Self

import pytest
from pydantic import BaseModel
from pydantic_settings import BaseSettings
from stix2 import Bundle
from stix2.v21.base import _STIXBase21

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator


class Item(BaseModel):
    id: str


class Settings(BaseSettings):
    pass


class Complete(StixDataProvider[Item, Settings, datetime]):
    """Implements every abstract member except ``get_settings_type``."""

    @property
    def name(self) -> str:
        return "items"

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        raise NotImplementedError

    def extract(self, id: str) -> Item:
        raise NotImplementedError

    def get_object_creators(self) -> list[StixObjectCreator[Item, _STIXBase21]]:
        return []

    def add_relationships(self, data: Item, bundle: Bundle) -> Bundle:
        return bundle

    @classmethod
    def from_settings(cls, config: Settings) -> Self:
        raise NotImplementedError


class WithoutSettingsType(Complete):
    pass


class WithSettingsType(Complete):
    @classmethod
    def get_settings_type(cls) -> type[Settings]:
        return Settings


def test_subclass_without_settings_type_cannot_be_instantiated() -> None:
    # Typed Any: mypy refuses to name an abstract class as a type value.
    provider_class: Any = WithoutSettingsType

    with pytest.raises(TypeError):
        provider_class()


def test_subclass_with_settings_type_is_instantiable() -> None:
    assert isinstance(WithSettingsType(), WithSettingsType)


def test_settings_type_returns_the_settings_class() -> None:
    assert WithSettingsType.get_settings_type() is Settings
