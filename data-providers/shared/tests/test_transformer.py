"""Transform: object creators, then the provider's ``add_relationships``."""

import logging
from datetime import UTC, datetime
from typing import Any, ClassVar, Self

import pytest
from pydantic import BaseModel
from stix2 import Bundle
from stix2.v21 import IntrusionSet, Location, Malware, Relationship
from stix2.v21.base import _STIXBase21

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.stix_extensions import ALIASES, SHARED_IDENTITY, AliasesExtension
from shared.transformer import Criticality, StixObjectCreator, TransformError

DATE = datetime(2026, 1, 1, tzinfo=UTC)


class Actor(BaseModel):
    name: str
    uses: list[str] = []
    countries: list[str] = []


class IntrusionSets(StixObjectCreator[Actor, IntrusionSet]):
    def transform(self, item: Actor) -> list[IntrusionSet]:
        return [IntrusionSet(name=item.name, created=DATE, modified=DATE)]


class Malwares(StixObjectCreator[Actor, Malware]):
    criticality: ClassVar[Criticality] = Criticality.NICE_TO_HAVE

    def transform(self, item: Actor) -> list[Malware]:
        return [Malware(name=name, is_family=True) for name in item.uses]


class Countries(StixObjectCreator[Actor, Location]):
    def transform(self, item: Actor) -> list[Location]:
        return [
            Location(
                country=code,
                extensions={ALIASES.id: AliasesExtension(aliases=[code])},
            )
            for code in item.countries
        ]


class Failing(StixObjectCreator[Actor, Location]):
    def transform(self, item: Actor) -> list[Location]:
        raise ValueError("boom")


class FailingNiceToHave(Malwares):
    def transform(self, item: Actor) -> list[Malware]:
        raise ValueError("boom")


class Provider(StixDataProvider[Actor, Any, datetime]):
    """A provider of fake actors, recording what ``add_relationships`` receives."""

    def __init__(self, *creators: StixObjectCreator[Actor, _STIXBase21]) -> None:
        self.creators = list(creators)
        self.received: list[tuple[Actor, Bundle]] = []

    @property
    def name(self) -> str:
        return "fake"

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        raise NotImplementedError

    def extract(self, id: str) -> Actor:
        raise NotImplementedError

    @classmethod
    def from_settings(cls, config: Any) -> Self:
        raise NotImplementedError

    def get_object_creators(self) -> list[StixObjectCreator[Actor, _STIXBase21]]:
        return self.creators

    def add_relationships(self, data: Actor, bundle: Bundle) -> Bundle:
        self.received.append((data, bundle))
        intrusion_sets = [o for o in bundle.get("objects", []) if o["type"] == "intrusion-set"]
        malwares = {o["name"]: o for o in bundle.get("objects", []) if o["type"] == "malware"}
        relationships = [
            Relationship(
                relationship_type="uses",
                source_ref=intrusion_set.id,
                target_ref=malwares[name].id,
            )
            for intrusion_set in intrusion_sets
            for name in data.uses
            if name in malwares
        ]
        return Bundle(objects=[*bundle.get("objects", []), *relationships])


def types(bundle: Bundle) -> list[str]:
    return [obj["type"] for obj in bundle.get("objects", [])]


def test_objects_of_every_creator_then_relationships() -> None:
    provider = Provider(IntrusionSets(), Malwares(), Countries())

    bundle = provider.transform(Actor(name="APT", uses=["X", "Y"], countries=["FR"]))

    assert types(bundle) == [
        "intrusion-set",
        "malware",
        "malware",
        "location",
        "relationship",
        "relationship",
    ]
    intrusion_set = bundle.get("objects", [])[0]
    assert {r.source_ref for r in bundle.get("objects", [])[4:]} == {intrusion_set.id}


def test_add_relationships_receives_the_native_model_and_the_objects() -> None:
    provider = Provider(IntrusionSets(), Malwares())
    actor = Actor(name="APT", uses=["X"])

    provider.transform(actor)

    ((received, bundle),) = provider.received
    assert received is actor
    assert types(bundle) == ["intrusion-set", "malware"]


def test_no_creator_gives_an_empty_bundle() -> None:
    assert Provider().transform(Actor(name="APT")).get("objects", []) == []


def test_failing_compulsory_creator_fails_the_element() -> None:
    with pytest.raises(TransformError, match="Failing") as raised:
        Provider(IntrusionSets(), Failing()).transform(Actor(name="APT"))

    assert isinstance(raised.value.__cause__, ValueError)


def test_failing_nice_to_have_creator_is_logged_and_adds_nothing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider = Provider(IntrusionSets(), FailingNiceToHave())

    with caplog.at_level(logging.WARNING):
        bundle = provider.transform(Actor(name="APT", uses=["X"]))

    assert types(bundle) == ["intrusion-set"]
    (record,) = caplog.records
    assert "FailingNiceToHave" in record.getMessage()
    assert record.exc_info is not None
    ((_, received),) = provider.received
    assert types(received) == ["intrusion-set"]


def test_the_bundle_has_no_header_when_an_extension_is_used() -> None:
    bundle = Provider(IntrusionSets(), Countries()).transform(
        Actor(name="APT", countries=["FR", "DE"])
    )

    ids = [obj["id"] for obj in bundle.get("objects", [])]
    assert SHARED_IDENTITY.id not in ids
    assert ALIASES.id not in ids
    assert types(bundle) == ["intrusion-set", "location", "location"]
