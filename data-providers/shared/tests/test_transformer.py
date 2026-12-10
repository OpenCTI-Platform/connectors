"""Two-phase transform: main object, object transformers, link rules."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar

import pytest
from stix2.v21 import IntrusionSet, Location, Malware, Relationship

from shared.stix_extensions import ALIASES, SHARED_IDENTITY, AliasesExtension
from shared.transformer import (
    Criticality,
    LinkTransformer,
    ObjectTransformer,
    StixObjects,
    Transform,
    TransformError,
)

DATE = datetime(2026, 1, 1, tzinfo=UTC)


@dataclass
class Actor:
    name: str
    uses: list[str] = field(default_factory=list)
    countries: list[str] = field(default_factory=list)


class IntrusionSets(ObjectTransformer[Actor, IntrusionSet]):
    stix_type = IntrusionSet

    def transform(self, item: Actor) -> Mapping[str, IntrusionSet]:
        return {item.name: IntrusionSet(name=item.name, created=DATE, modified=DATE)}


class Malwares(ObjectTransformer[Actor, Malware]):
    stix_type = Malware
    criticality = Criticality.NICE_TO_HAVE

    def transform(self, item: Actor) -> Mapping[str, Malware]:
        return {name: Malware(name=name, is_family=True) for name in item.uses}


class Countries(ObjectTransformer[Actor, Location]):
    stix_type = Location

    def transform(self, item: Actor) -> Mapping[str, Location]:
        return {
            code: Location(
                country=code,
                extensions={ALIASES.id: AliasesExtension(aliases=[code])},
            )
            for code in item.countries
        }


class UsesMalware(LinkTransformer[Actor]):
    def transform(self, item: Actor, objects: StixObjects) -> list[Relationship]:
        relationships = []
        for name in item.uses:
            malware = objects.get(Malware, name)
            if malware is not None:
                relationships.append(
                    Relationship(
                        relationship_type="uses", source_ref=objects.main.id, target_ref=malware.id
                    )
                )
        return relationships


class Failing(ObjectTransformer[Actor, Any]):
    stix_type = Location
    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    def transform(self, item: Actor) -> Mapping[str, Any]:
        raise ValueError("boom")


class FailingNiceToHave(Malwares):
    def transform(self, item: Actor) -> Mapping[str, Malware]:
        raise ValueError("boom")


class FailingLink(LinkTransformer[Actor]):
    def transform(self, item: Actor, objects: StixObjects) -> list[Relationship]:
        raise ValueError("boom")


class FailingNiceToHaveLink(FailingLink):
    criticality = Criticality.NICE_TO_HAVE


class DanglingLink(LinkTransformer[Actor]):
    def transform(self, item: Actor, objects: StixObjects) -> list[Relationship]:
        other = Malware(name="never added", is_family=True)
        return [Relationship(relationship_type="uses", source_ref=objects.main.id, target_ref=other.id)]


class TwoMains(IntrusionSets):
    def transform(self, item: Actor) -> Mapping[str, IntrusionSet]:
        return {"a": IntrusionSet(name="a"), "b": IntrusionSet(name="b")}


def types(bundle: Any) -> list[str]:
    return [obj["type"] for obj in bundle.objects]


def test_main_then_objects_then_relationships() -> None:
    transform = Transform(IntrusionSets(), [Malwares()], [UsesMalware()])

    bundle = transform.run(Actor("APT", uses=["X", "Y"]))

    assert types(bundle) == ["intrusion-set", "malware", "malware", "relationship", "relationship"]
    main = bundle.objects[0]
    assert {r.source_ref for r in bundle.objects[3:]} == {main.id}


def test_objects_are_looked_up_by_native_key() -> None:
    objects = StixObjects(IntrusionSet(name="APT"), {Malware: {"X": Malware(name="X", is_family=True)}})

    assert objects.get(Malware, "X").name == "X"  # type: ignore[union-attr]
    assert objects.get(Malware, "Z") is None
    assert objects.get(Malware, None) is None
    assert objects.of(Location) == {}


def test_two_object_transformers_of_one_type_are_refused() -> None:
    with pytest.raises(ValueError, match="Malware"):
        Transform(IntrusionSets(), [Malwares(), FailingNiceToHave()])


def test_failing_main_fails_the_element() -> None:
    class FailingMain(IntrusionSets):
        def transform(self, item: Actor) -> Mapping[str, IntrusionSet]:
            raise ValueError("boom")

    with pytest.raises(TransformError, match="FailingMain"):
        Transform(FailingMain()).run(Actor("APT"))


def test_main_must_build_exactly_one_object() -> None:
    with pytest.raises(TransformError, match="2 objects"):
        Transform(TwoMains()).run(Actor("APT"))


def test_failing_compulsory_object_transformer_fails_the_element() -> None:
    with pytest.raises(TransformError, match="Failing"):
        Transform(IntrusionSets(), [Failing()]).run(Actor("APT"))


def test_failing_nice_to_have_object_transformer_adds_nothing() -> None:
    transform = Transform(IntrusionSets(), [FailingNiceToHave()], [UsesMalware()])

    bundle = transform.run(Actor("APT", uses=["X"]))

    assert types(bundle) == ["intrusion-set"]


def test_failing_compulsory_link_fails_the_element() -> None:
    with pytest.raises(TransformError, match="FailingLink"):
        Transform(IntrusionSets(), links=[FailingLink()]).run(Actor("APT"))


def test_failing_nice_to_have_link_adds_nothing() -> None:
    transform = Transform(IntrusionSets(), [Malwares()], [FailingNiceToHaveLink()])

    assert types(transform.run(Actor("APT", uses=["X"]))) == ["intrusion-set", "malware"]


def test_dangling_relationship_fails_the_element() -> None:
    with pytest.raises(TransformError, match="not built"):
        Transform(IntrusionSets(), links=[DanglingLink()]).run(Actor("APT"))


def test_header_once_when_an_extension_is_used() -> None:
    bundle = Transform(IntrusionSets(), [Countries()]).run(Actor("APT", countries=["FR", "DE"]))

    ids = [obj["id"] for obj in bundle.objects]
    assert ids[:2] == [SHARED_IDENTITY.id, ALIASES.id]
    assert ids.count(ALIASES.id) == 1


def test_no_header_without_extension() -> None:
    bundle = Transform(IntrusionSets(), [Countries()]).run(Actor("APT"))

    assert types(bundle) == ["intrusion-set"]
