"""Contract: a provider must declare its settings type to be instantiable."""

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Self

import pytest
from pydantic import BaseModel
from pydantic_settings import BaseSettings
from stix2 import AttackPattern, Bundle
from stix2.v21.base import _STIXBase21

from shared.mitre_attack_shared_memory_store import MitreAttackSharedStixMemoryStore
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


BUNDLE_TEXT = json.dumps(
    {
        "type": "bundle",
        "id": "bundle--5d0092c5-5f74-4287-9642-33f4c354e56d",
        "objects": [
            {
                "type": "attack-pattern",
                "spec_version": "2.1",
                "id": "attack-pattern--0a3ead4e-6d47-4ccb-854c-a6a4f9d96b22",
                "created": "2020-01-01T00:00:00.000Z",
                "modified": "2020-01-01T00:00:00.000Z",
                "name": "Technique",
            }
        ],
    }
)


class UsesMitre(WithSettingsType):
    def get_object_creators(self) -> list[StixObjectCreator[Item, _STIXBase21]]:
        self.shared_stores["mitre_attack"].get_store().query()
        return []


def test_shared_stores_are_built_on_first_access_and_once(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(BUNDLE_TEXT)
    monkeypatch.setenv("MITRE_ATTACK_LOCAL_FILE_PATH", str(path))
    built: list[Any] = []
    real = MitreAttackSharedStixMemoryStore.from_settings

    def counting(cls: Any, config: Any, *args: Any) -> Any:
        built.append(config)
        return real(config, *args)

    monkeypatch.setattr(MitreAttackSharedStixMemoryStore, "from_settings", classmethod(counting))

    provider = WithSettingsType()
    assert built == []  # nothing loaded by construction
    stores = provider.shared_stores
    assert list(stores) == ["mitre_attack"]
    assert len(stores["mitre_attack"].get_store().query()) == 1
    assert provider.shared_stores is stores
    assert len(built) == 1


def test_creators_read_the_mitre_store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(BUNDLE_TEXT)
    monkeypatch.setenv("MITRE_ATTACK_LOCAL_FILE_PATH", str(path))
    assert UsesMitre().get_object_creators() == []


def test_failed_load_raises_at_access(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MITRE_ATTACK_LOCAL_FILE_PATH", str(tmp_path / "missing.json"))
    with pytest.raises(Exception):
        UsesMitre().get_object_creators()


class PassesCustomThrough(WithSettingsType):
    def get_object_creators(self) -> list[StixObjectCreator[Item, _STIXBase21]]:
        class Creator(StixObjectCreator[Item, _STIXBase21]):
            def transform(self, item: Item) -> list[_STIXBase21]:
                return [AttackPattern(name="Technique", x_mitre_version="1.0", allow_custom=True)]

        return [Creator()]


def test_custom_property_already_on_an_object_reaches_the_bundle() -> None:
    bundle = PassesCustomThrough().transform(Item(id="a"))
    [pattern] = bundle["objects"]
    assert pattern["x_mitre_version"] == "1.0"
