"""Contract: a memory store creator reads the store it was given and leaves it as it was."""

from pydantic import BaseModel
from stix2 import AttackPattern, Filter, MemoryStore

from shared.memory_store_creator import MemoryStoreStixObjectCreator


class Item(BaseModel):
    name: str


PATTERN = AttackPattern(name="Technique")


class ByName(MemoryStoreStixObjectCreator[Item, AttackPattern]):
    def transform(self, item: Item) -> list[AttackPattern]:
        found = self._store.query([Filter("name", "=", item.name)])
        return [obj for obj in found if isinstance(obj, AttackPattern)]


def test_creator_queries_the_store_it_was_given() -> None:
    creator = ByName(MemoryStore(stix_data=[PATTERN]))
    assert creator.transform(Item(name="Technique")) == [PATTERN]
    assert creator.transform(Item(name="Other")) == []


def test_store_is_unchanged_by_the_transforms() -> None:
    store = MemoryStore(stix_data=[PATTERN])
    creator = ByName(store)
    for name in ("Technique", "Other", "Technique"):
        creator.transform(Item(name=name))
    assert [obj["id"] for obj in store.query()] == [PATTERN["id"]]
