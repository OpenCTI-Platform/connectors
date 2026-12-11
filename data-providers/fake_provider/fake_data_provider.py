from datetime import datetime
from typing import Self

from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator
from stix2 import Bundle
from stix2.v21.base import _STIXBase21


class FakeProviderSettings(BaseSettings):
    """Settings read from FAKE_PROVIDER_* environment variables."""

    model_config = SettingsConfigDict(env_prefix="FAKE_PROVIDER_")

    indicator_count: int = 3


class FakeIndicator(BaseModel):
    """Native data model, as a source API would return it."""

    id: str
    name: str
    ip: str
    created_at: datetime


class FakeDataProvider(StixDataProvider[FakeIndicator, FakeProviderSettings]):
    """Fake provider, for testing the connector."""

    def __init__(self, settings: FakeProviderSettings) -> None:
        self.settings = settings

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        raise NotImplementedError

    def extract(self, id: str) -> FakeIndicator:
        raise NotImplementedError

    @property
    def name(self) -> str:
        return "Fake indicators"

    def get_object_creators(self) -> list[StixObjectCreator[FakeIndicator, _STIXBase21]]:
        raise NotImplementedError

    def add_relationships(self, data: FakeIndicator, bundle: Bundle) -> Bundle:
        raise NotImplementedError

    @classmethod
    def get_settings_type(cls) -> type[FakeProviderSettings]:
        return FakeProviderSettings

    @classmethod
    def from_settings(cls, config: FakeProviderSettings) -> Self:
        raise NotImplementedError
