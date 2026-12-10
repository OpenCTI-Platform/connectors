import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from shared.stix_compliance import compliance_errors
from shared.stix_extensions import ALIASES, SHARED_IDENTITY
from shared.transformer import TransformError
from stix2 import Bundle

from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.provider import CrowdStrikeActorsDataProvider
from crowdstrike_actor.transform import (
    AttackPatternsCreator,
    IntrusionSetCreator,
    LocationsCreator,
    MalwareCreator,
    SectorsCreator,
    link_attack_patterns_to_intrusion_set,
    link_locations_to_intrusion_set,
    link_malware_to_intrusion_set,
    link_sectors_to_intrusion_set,
)

FIXTURES = Path(__file__).parent / "fixtures"

FIRST_SEEN = datetime.fromtimestamp(1200000000, tz=UTC)
LAST_SEEN = datetime.fromtimestamp(1700000000, tz=UTC)
CREATED = datetime.fromtimestamp(1400000000, tz=UTC)
MODIFIED = datetime.fromtimestamp(1765000000, tz=UTC)

def record(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / f"{name}.json").read_text())
    return data


def actor(name: str = "full", **changes: Any) -> CrowdStrikeActor:
    return CrowdStrikeActor.model_validate({**record(name), **changes})


def run(item: CrowdStrikeActor) -> Bundle:
    provider = CrowdStrikeActorsDataProvider(client=None)  # type: ignore[arg-type]
    return provider.transform(item)


def intrusion_set_of(item: CrowdStrikeActor) -> Any:
    (intrusion_set,) = IntrusionSetCreator().transform(item)
    return intrusion_set


def of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    return [obj for obj in bundle.objects if obj["type"] == stix_type]


def by_id(bundle: Bundle) -> dict[str, Any]:
    return {obj["id"]: obj for obj in bundle.objects}


def label(obj: Any) -> str:
    return str(obj.get("name") or obj["id"])


def links(bundle: Bundle, relationship_type: str) -> set[tuple[str, str]]:
    """(source name, target name) of each relationship of the type."""
    objects = by_id(bundle)
    return {
        (label(objects[rel["source_ref"]]), label(objects[rel["target_ref"]]))
        for rel in of_type(bundle, "relationship")
        if rel["relationship_type"] == relationship_type
    }


def relationships(bundle: Bundle, relationship_type: str, target_name: str) -> list[Any]:
    objects = by_id(bundle)
    return [
        rel
        for rel in of_type(bundle, "relationship")
        if rel["relationship_type"] == relationship_type
        and label(objects[rel["target_ref"]]) == target_name
    ]


def main(bundle: Bundle) -> Any:
    (intrusion_set,) = of_type(bundle, "intrusion-set")
    return intrusion_set


# --- main object


def test_intrusion_set_properties() -> None:
    intrusion_set = intrusion_set_of(actor())

    assert intrusion_set["name"] == "FANCY BEAR"
    assert intrusion_set["description"] == "An adversary targeting governments."
    assert intrusion_set["aliases"] == ["FANCYBEAR", "APT28", "Sofacy", "FancyBear"]
    assert intrusion_set["first_seen"] == FIRST_SEEN
    assert intrusion_set["last_seen"] == LAST_SEEN
    assert intrusion_set["primary_motivation"] == "geopolitical"
    assert intrusion_set["secondary_motivations"] == ["organizational-gain"]
    assert intrusion_set["labels"] == ["State-Sponsored", "Espionage", "Bragging", "targeted"]
    (reference,) = intrusion_set["external_references"]
    assert reference["source_name"] == "CrowdStrike"
    assert reference["external_id"] == "12345"
    assert reference["url"] == "https://falcon.crowdstrike.com/intelligence/actors/fancy-bear/"


def test_intrusion_set_has_no_custom_property() -> None:
    built = IntrusionSetCreator().transform(actor())

    assert len(built) == 1
    assert [key for key in built[0] if key.startswith("x_")] == []


def test_description_falls_back_to_rich_text_then_short() -> None:
    rich = intrusion_set_of(actor(description=""))
    short = intrusion_set_of(actor(description=None, rich_text_description=None))

    assert rich["description"] == "An adversary targeting governments."
    assert short["description"] == "An adversary."


def test_remove_html_tags_unescapes_entities() -> None:
    assert IntrusionSetCreator().remove_html_tags("<p>A &amp; B</p>\n") == "A & B"


def test_equal_activity_dates_are_one_second_apart() -> None:
    intrusion_set = intrusion_set_of(
        actor(first_activity_date=1700000000, last_activity_date=1700000000)
    )

    assert (intrusion_set["last_seen"] - intrusion_set["first_seen"]).total_seconds() == 1


def test_reversed_activity_dates_are_swapped() -> None:
    intrusion_set = intrusion_set_of(
        actor(first_activity_date=1700000000, last_activity_date=1200000000)
    )

    assert intrusion_set["first_seen"] == FIRST_SEEN
    assert intrusion_set["last_seen"] == LAST_SEEN


def test_created_and_modified_come_from_the_record() -> None:
    bundle = run(actor())

    for obj in bundle.objects:
        assert obj["created"] == CREATED
        assert obj["modified"] == MODIFIED


def test_created_defaults_to_the_modification_date() -> None:
    intrusion_set = main(run(actor("minimal")))

    assert intrusion_set["created"] == MODIFIED
    assert intrusion_set["modified"] == MODIFIED


# --- object creators


def names(creator: Any, item: CrowdStrikeActor) -> list[str]:
    return [obj["name"] for obj in creator.transform(item)]


def test_locations_are_built_once_per_slug() -> None:
    locations = LocationsCreator().transform(actor())

    assert sorted(loc["name"] for loc in locations) == [
        "Russian Federation",
        "United States",
        "Western Europe",
    ]
    (russia,) = [loc for loc in locations if loc["name"] == "Russian Federation"]
    assert russia["country"] == "RU"
    assert russia["created"] == CREATED


def test_a_country_both_origin_and_target_gives_one_location() -> None:
    item = actor(
        "minimal",
        origins=[{"slug": "ru", "value": "Russian Federation"}],
        target_countries=[{"slug": "ru", "value": "Russian Federation"}],
    )

    assert names(LocationsCreator(), item) == ["Russian Federation"]


def test_sectors_are_named_by_industry() -> None:
    assert sorted(names(SectorsCreator(), actor())) == ["Government", "Think Tanks"]


def test_attack_patterns_are_named_by_technique_id() -> None:
    assert sorted(names(AttackPatternsCreator(), actor())) == ["T1059", "T1566"]


def test_malware_used_and_developed_is_built_once() -> None:
    assert names(MalwareCreator(), actor()) == ["X-Agent", "Zebrocy"]


@pytest.mark.parametrize(
    "creator",
    [LocationsCreator(), SectorsCreator(), AttackPatternsCreator(), MalwareCreator()],
)
def test_an_object_creator_without_data_builds_nothing(creator: Any) -> None:
    assert creator.transform(actor("minimal")) == []


# --- link functions


@pytest.mark.parametrize(
    "link",
    [
        link_locations_to_intrusion_set,
        link_sectors_to_intrusion_set,
        link_attack_patterns_to_intrusion_set,
        link_malware_to_intrusion_set,
    ],
)
def test_a_link_function_without_objects_links_nothing(link: Any) -> None:
    bundle = Bundle(objects=[intrusion_set_of(actor())])

    assert link(actor(), bundle) == []


def test_a_link_function_without_intrusion_set_links_nothing() -> None:
    bundle = Bundle(objects=[*LocationsCreator().transform(actor())])

    assert link_locations_to_intrusion_set(actor(), bundle) == []


def test_a_country_both_origin_and_target_is_one_location() -> None:
    bundle = run(actor())

    (russia,) = [loc for loc in of_type(bundle, "location") if loc["name"] == "Russian Federation"]
    assert relationships(bundle, "originates-from", "Russian Federation")[0]["target_ref"] == russia.id
    assert relationships(bundle, "targets", "Russian Federation")[0]["target_ref"] == russia.id


def test_origin_locations() -> None:
    bundle = run(actor())

    assert links(bundle, "originates-from") == {("FANCY BEAR", "Russian Federation")}
    (russia,) = [loc for loc in of_type(bundle, "location") if loc["name"] == "Russian Federation"]
    assert russia["country"] == "RU"
    assert russia["extensions"][ALIASES.id]["aliases"] == ["RU"]
    (relationship,) = relationships(bundle, "originates-from", "Russian Federation")
    assert "start_time" not in relationship


def test_targeted_locations() -> None:
    bundle = run(actor())

    assert links(bundle, "targets") >= {
        ("FANCY BEAR", "United States"),
        ("FANCY BEAR", "Western Europe"),
        ("FANCY BEAR", "Russian Federation"),
    }
    names = [loc["name"] for loc in of_type(bundle, "location")]
    assert sorted(names) == ["Russian Federation", "United States", "Western Europe"]
    (region,) = [loc for loc in of_type(bundle, "location") if loc["name"] == "Western Europe"]
    assert region["region"] == "western-europe"
    assert "country" not in region
    (relationship,) = relationships(bundle, "targets", "United States")
    assert relationship["start_time"] == FIRST_SEEN
    assert relationship["stop_time"] == LAST_SEEN


def test_unknown_and_incomplete_locations_are_skipped() -> None:
    bundle = run(
        actor(
            "minimal",
            target_countries=[
                {"slug": "unknown", "value": "Unknown"},
                {"slug": None, "value": "Nowhere"},
                {"slug": "fr", "value": None},
            ],
        )
    )

    assert of_type(bundle, "location") == []


def test_region_outside_the_vocabulary_keeps_its_slug() -> None:
    bundle = run(actor("minimal", origins=[{"slug": "middle-east", "value": "Middle East"}]))

    (region,) = of_type(bundle, "location")
    assert region["region"] == "middle-east"
    assert compliance_errors(bundle) == []


def test_targeted_sectors() -> None:
    bundle = run(actor())

    assert {("FANCY BEAR", "Government"), ("FANCY BEAR", "Think Tanks")} <= links(
        bundle, "targets"
    )
    sectors = {obj["name"]: obj for obj in of_type(bundle, "identity")}
    assert set(sectors) == {"Government", "Think Tanks"}
    assert sectors["Government"]["identity_class"] == "class"
    assert sectors["Government"]["sectors"] == ["government"]
    assert "sectors" not in sectors["Think Tanks"]
    (relationship,) = relationships(bundle, "targets", "Government")
    assert relationship["start_time"] == FIRST_SEEN


def test_attack_patterns() -> None:
    bundle = run(actor())

    patterns = {obj["name"]: obj for obj in of_type(bundle, "attack-pattern")}
    assert set(patterns) == {"T1566", "T1059"}
    (reference,) = patterns["T1566"]["external_references"]
    assert reference["source_name"] == "mitre-attack"
    assert reference["external_id"] == "T1566"
    assert links(bundle, "uses") >= {("FANCY BEAR", "T1566"), ("FANCY BEAR", "T1059")}
    (relationship,) = relationships(bundle, "uses", "T1566")
    assert relationship["start_time"] == FIRST_SEEN
    assert relationship["stop_time"] == LAST_SEEN


def test_malware() -> None:
    bundle = run(actor())

    malware = {obj["name"]: obj for obj in of_type(bundle, "malware")}
    assert set(malware) == {"X-Agent", "Zebrocy"}
    assert all(obj["is_family"] for obj in malware.values())
    assert {("FANCY BEAR", "X-Agent"), ("FANCY BEAR", "Zebrocy")} <= links(bundle, "uses")
    assert links(bundle, "authored-by") == {("Zebrocy", "FANCY BEAR")}
    (uses,) = relationships(bundle, "uses", "Zebrocy")
    assert uses["start_time"] == FIRST_SEEN
    (authored_by,) = [r for r in of_type(bundle, "relationship") if r["relationship_type"] == "authored-by"]
    assert authored_by["source_ref"] == malware["Zebrocy"].id
    assert "start_time" not in authored_by


def test_a_failing_nice_to_have_part_keeps_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any, item: CrowdStrikeActor) -> list[Any]:
        raise RuntimeError("boom")

    monkeypatch.setattr(MalwareCreator, "transform", fail)

    bundle = run(actor())

    assert main(bundle)["name"] == "FANCY BEAR"
    assert of_type(bundle, "malware") == []
    assert links(bundle, "authored-by") == set()
    assert of_type(bundle, "attack-pattern") != []
    ids = set(by_id(bundle))
    for relationship in of_type(bundle, "relationship"):
        assert {relationship["source_ref"], relationship["target_ref"]} <= ids


def test_a_failing_compulsory_part_fails_the_element(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(self: Any, item: CrowdStrikeActor) -> list[Any]:
        raise RuntimeError("boom")

    monkeypatch.setattr(AttackPatternsCreator, "transform", fail)

    with pytest.raises(TransformError):
        run(actor())


# --- whole bundle


def test_minimal_record_gives_the_intrusion_set() -> None:
    bundle = run(actor("minimal"))

    assert [obj["type"] for obj in bundle.objects] == ["intrusion-set"]
    assert main(bundle)["name"] == "FANCY BEAR"


@pytest.mark.parametrize("name", ["full", "minimal"])
def test_no_author_marking_nor_confidence(name: str) -> None:
    bundle = run(actor(name))

    assert of_type(bundle, "marking-definition") == []
    for obj in bundle.objects:
        assert "created_by_ref" not in obj
        assert "object_marking_refs" not in obj
        assert "confidence" not in obj


def test_the_bundle_has_no_header() -> None:
    bundle = run(actor())

    ids = [obj["id"] for obj in bundle.objects]
    assert SHARED_IDENTITY.id not in ids
    assert ALIASES.id not in ids
    assert of_type(bundle, "extension-definition") == []
    assert [obj["id"] for obj in of_type(bundle, "location") if "extensions" in obj] != []


def test_same_record_gives_the_same_objects() -> None:
    def without_ids(bundle: Bundle) -> list[Any]:
        objects = by_id(bundle)
        result = []
        for obj in bundle.objects:
            data = {k: v for k, v in json.loads(obj.serialize()).items() if k != "id"}
            for ref in ("source_ref", "target_ref"):
                if ref in data:
                    data[ref] = label(objects[obj[ref]])
            result.append(data)
        return result

    assert without_ids(run(actor())) == without_ids(run(actor()))


@pytest.mark.parametrize("name", ["full", "minimal"])
def test_compliance(name: str) -> None:
    assert compliance_errors(run(actor(name))) == []
