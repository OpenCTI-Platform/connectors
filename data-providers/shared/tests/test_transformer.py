"""Transform: object creators, then the provider's ``add_relationships``."""

import logging
from datetime import UTC, datetime
from typing import Any, ClassVar, Self

import pytest
from pydantic import BaseModel
from pydantic_settings import BaseSettings
from stix2 import Bundle
from stix2.v21 import AttackPattern, IntrusionSet, Location, Malware, Relationship
from stix2.v21.base import _STIXBase21

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import (
    Criticality,
    StixObjectCreator,
    StixRelationshipCreator,
    TransformError,
    strip_link_markers,
)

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
            Location(country=code) for code in item.countries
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
    def get_settings_type(cls) -> type[Any]:
        return BaseSettings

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


def test_the_bundle_has_no_header() -> None:
    bundle = Provider(IntrusionSets(), Countries()).transform(
        Actor(name="APT", countries=["FR", "DE"])
    )

    assert types(bundle) == ["intrusion-set", "location", "location"]


class _Linker(StixRelationshipCreator):
    def get_relationships(self) -> list[Relationship]:
        return []


def test_get_relations_by_types_links_every_source_to_every_target() -> None:
    malwares = [Malware(name=name, is_family=True) for name in ("a", "b")]
    patterns = [AttackPattern(name=name) for name in ("c", "d")]
    linker = _Linker(Bundle(objects=[*malwares, *patterns]))

    relations = linker.get_relations_by_types("malware", "attack-pattern", "uses")

    assert {(r.source_ref, r.target_ref) for r in relations} == {
        (m.id, p.id) for m in malwares for p in patterns
    }
    assert len(relations) == 4
    assert {r.relationship_type for r in relations} == {"uses"}
    sources = {m.id: (m.created, m.modified) for m in malwares}
    assert all((r.created, r.modified) == sources[r.source_ref] for r in relations)


def test_get_relations_by_types_without_target_or_self_link() -> None:
    linker = _Linker(Bundle(objects=[Malware(name="a", is_family=True)]))

    assert linker.get_relations_by_types("malware", "attack-pattern", "uses") == []
    assert linker.get_relations_by_types("malware", "malware", "related-to") == []


def test_get_relations_by_types_on_an_empty_bundle() -> None:
    assert _Linker(Bundle()).get_relations_by_types("malware", "tool", "uses") == []


LATER = datetime(2026, 6, 1, tzinfo=UTC)


def _dated_pair(
    source_seen: tuple[datetime | None, datetime | None],
    target_seen: tuple[datetime | None, datetime | None],
) -> tuple[IntrusionSet, Malware, _Linker]:
    group = IntrusionSet(name="APT", created=DATE, modified=DATE, first_seen=source_seen[0], last_seen=source_seen[1])
    family = Malware(name="X", is_family=True, created=DATE, modified=DATE, first_seen=target_seen[0], last_seen=target_seen[1])
    return group, family, _Linker(Bundle(objects=[group, family]))


def test_activity_from_source_takes_the_source_dates() -> None:
    _, _, linker = _dated_pair((DATE, LATER), (None, None))

    (relation,) = linker.get_relations_by_types("intrusion-set", "malware", "uses", activity_from="source")

    assert relation.start_time == DATE
    assert relation.stop_time == LATER


def test_activity_from_target_takes_the_target_dates() -> None:
    _, _, linker = _dated_pair((None, None), (DATE, LATER))

    (relation,) = linker.get_relations_by_types("intrusion-set", "malware", "uses", activity_from="target")

    assert relation.start_time == DATE
    assert relation.stop_time == LATER


def test_activity_from_with_absent_dates_leaves_them_out() -> None:
    _, _, linker = _dated_pair((None, None), (DATE, LATER))

    (relation,) = linker.get_relations_by_types("intrusion-set", "malware", "uses", activity_from="source")

    assert relation.get("start_time") is None
    assert relation.get("stop_time") is None


def test_activity_from_leaves_out_a_stop_time_equal_to_the_start() -> None:
    _, _, linker = _dated_pair((None, None), (DATE, DATE))

    (relation,) = linker.get_relations_by_types("intrusion-set", "malware", "uses", activity_from="target")

    assert relation.start_time == DATE
    assert relation.get("stop_time") is None


def test_without_activity_from_no_dates_are_set() -> None:
    _, _, linker = _dated_pair((DATE, LATER), (DATE, LATER))

    (relation,) = linker.get_relations_by_types("intrusion-set", "malware", "uses")

    assert relation.get("start_time") is None
    assert relation.get("stop_time") is None


def test_get_relations_by_marker_links_only_the_marked_target() -> None:
    group = IntrusionSet(name="APT", created=DATE, modified=DATE)
    marked = Malware(name="X", is_family=True, created=DATE, modified=DATE, labels=["link:uses"])
    unmarked = Malware(name="Y", is_family=True, created=DATE, modified=DATE)
    linker = _Linker(Bundle(objects=[group, marked, unmarked], allow_custom=True))

    relations = linker.get_relations_by_marker("intrusion-set", "malware", "uses", marked_end="target")

    assert [(r.source_ref, r.target_ref) for r in relations] == [(group.id, marked.id)]


def test_get_relations_by_marker_links_only_the_marked_source() -> None:
    marked = Malware(name="A", is_family=True, created=DATE, modified=DATE, labels=["link:variant-of"])
    variant = Malware(name="B", is_family=True, created=DATE, modified=DATE)
    linker = _Linker(Bundle(objects=[marked, variant], allow_custom=True))

    relations = linker.get_relations_by_marker("malware", "malware", "variant-of", marked_end="source")

    assert [(r.source_ref, r.target_ref) for r in relations] == [(marked.id, variant.id)]


def test_get_relations_by_marker_with_ends_of_the_same_type_uses_the_named_end() -> None:
    family = Malware(name="A", is_family=True, created=DATE, modified=DATE, labels=["link:variant-of"])
    variant = Malware(name="B", is_family=True, created=DATE, modified=DATE)
    linker = _Linker(Bundle(objects=[family, variant], allow_custom=True))

    relations = linker.get_relations_by_marker("malware", "malware", "variant-of", marked_end="target")

    assert [(r.source_ref, r.target_ref) for r in relations] == [(variant.id, family.id)]


def test_get_relations_by_marker_same_type_does_not_link_two_marked_objects() -> None:
    main = Malware(name="Main", is_family=True, created=DATE, modified=DATE)
    variant_a = Malware(name="A", is_family=True, created=DATE, modified=DATE, labels=["link:variant-of"])
    variant_b = Malware(name="B", is_family=True, created=DATE, modified=DATE, labels=["link:variant-of"])
    linker = _Linker(Bundle(objects=[main, variant_a, variant_b], allow_custom=True))

    relations = linker.get_relations_by_marker("malware", "malware", "variant-of", marked_end="target")

    assert sorted((r.source_ref, r.target_ref) for r in relations) == sorted(
        [(main.id, variant_a.id), (main.id, variant_b.id)]
    )


def test_get_relations_by_marker_same_type_marked_source_is_not_linked_to_marked_target() -> None:
    main = Malware(name="Main", is_family=True, created=DATE, modified=DATE)
    variant_a = Malware(name="A", is_family=True, created=DATE, modified=DATE, labels=["link:variant-of"])
    variant_b = Malware(name="B", is_family=True, created=DATE, modified=DATE, labels=["link:variant-of"])
    linker = _Linker(Bundle(objects=[main, variant_a, variant_b], allow_custom=True))

    relations = linker.get_relations_by_marker("malware", "malware", "variant-of", marked_end="source")

    assert sorted((r.source_ref, r.target_ref) for r in relations) == sorted(
        [(variant_a.id, main.id), (variant_b.id, main.id)]
    )


def test_get_relations_by_marker_without_marked_object_links_nothing() -> None:
    group = IntrusionSet(name="APT", created=DATE, modified=DATE, labels=["link:other"])
    family = Malware(name="X", is_family=True, created=DATE, modified=DATE)
    linker = _Linker(Bundle(objects=[group, family], allow_custom=True))

    assert linker.get_relations_by_marker("intrusion-set", "malware", "uses", marked_end="target") == []


def test_get_relations_by_marker_passes_activity_from() -> None:
    group = IntrusionSet(name="APT", created=DATE, modified=DATE, first_seen=DATE, last_seen=LATER)
    marked = Malware(name="X", is_family=True, created=DATE, modified=DATE, labels=["link:uses"])
    linker = _Linker(Bundle(objects=[group, marked], allow_custom=True))

    (relation,) = linker.get_relations_by_marker(
        "intrusion-set", "malware", "uses", marked_end="target", activity_from="source"
    )

    assert relation.start_time == DATE
    assert relation.stop_time == LATER


def test_link_marker_is_link_then_the_relationship_type() -> None:
    assert _Linker(Bundle()).link_marker("uses") == "link:uses"


def test_strip_link_markers_removes_only_markers_and_keeps_the_rest() -> None:
    marked = Malware(
        name="X",
        is_family=True,
        created=DATE,
        modified=DATE,
        labels=["link:uses", "from-source"],
        x_custom="kept",
        allow_custom=True,
    )
    only_marker = Malware(name="Y", is_family=True, created=DATE, modified=DATE, labels=["link:uses"])

    stripped = strip_link_markers(Bundle(objects=[marked, only_marker], allow_custom=True))

    kept, emptied = stripped.get("objects", [])
    assert kept.id == marked.id
    assert kept.created == DATE and kept.modified == DATE
    assert kept.labels == ["from-source"]
    assert kept.x_custom == "kept"
    assert emptied.id == only_marker.id
    assert emptied.get("labels") is None


class MarkedMalwares(StixObjectCreator[Actor, Malware]):
    def transform(self, item: Actor) -> list[Malware]:
        return [
            Malware(name=name, is_family=True, created=DATE, modified=DATE, labels=["link:uses"])
            for name in item.uses
        ]


def test_transform_returns_no_link_marker_and_links_the_marked_objects() -> None:
    provider = Provider(IntrusionSets(), MarkedMalwares())

    bundle = provider.transform(Actor(name="APT", uses=["X"]))

    malware = next(o for o in bundle.get("objects", []) if o["type"] == "malware")
    relationship = next(o for o in bundle.get("objects", []) if o["type"] == "relationship")
    assert malware.get("labels") is None
    assert relationship["target_ref"] == malware["id"]
