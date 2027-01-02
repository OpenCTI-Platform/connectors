from connector.reconcile import (
    OpenCTIEntity,
    Policy,
    build_plan,
    needs_catalogue,
)
from rst_threat_library_client.models import RstIntrusionSet

OPEN = Policy(max_confidence=100)


def rst(name, *aliases):
    return RstIntrusionSet.model_validate(
        {"name": name, "aliases": list(aliases), "modified": "2026-03-01T00:00:00Z"}
    )


def octi(name, *aliases, **extra):
    return OpenCTIEntity(id=f"id-{name}", name=name, aliases=aliases, **extra)


def merges(plan):
    return [(m.target.name, sorted(s.name for s in m.sources)) for m in plan.merges]


def removals(plan):
    return [(r.entity.name, r.aliases) for r in plan.removals]


def test_nothing_to_do_when_names_agree():
    plan = build_plan([rst("A", "B")], [octi("A", "B")], OPEN)

    assert plan.resolutions() == []
    assert plan.held_back == set()


def test_duplicates_are_merged_into_the_canonical_name():
    plan = build_plan(
        [rst("A", "B", "C")],
        [octi("B", "x", "y", confidence_level=90), octi("a"), octi("C")],
        OPEN,
    )

    assert merges(plan) == [("a", ["B", "C"])]
    assert plan.merges[0].names == {"A"}


def test_without_canonical_name_the_highest_confidence_is_kept():
    plan = build_plan(
        [rst("A", "B", "C")],
        [octi("B", "x", "y", confidence_level=50), octi("C", confidence_level=80)],
        OPEN,
    )

    assert merges(plan) == [("C", ["B"])]


def test_foreign_alias_is_removed():
    plan = build_plan([rst("X", "k"), rst("Y")], [octi("X", "k", "y")], OPEN)

    assert removals(plan) == [("X", ("y",))]
    assert plan.removals[0].names == {"X", "Y"}
    assert plan.merges == []


def test_entity_renamed_by_an_earlier_import_is_repaired():
    plan = build_plan([rst("X"), rst("Y")], [octi("Y", "X")], OPEN)

    assert removals(plan) == [("Y", ("X",))]


def test_entity_unknown_to_rst_that_groups_two_threats_loses_both():
    plan = build_plan([rst("P"), rst("Q")], [octi("Z", "P", "Q", "own")], OPEN)

    assert removals(plan) == [("Z", ("P", "Q"))]


def test_split_entity_is_not_merged_in_the_same_run():
    plan = build_plan([rst("A", "B"), rst("Y")], [octi("A"), octi("B", "Y")], OPEN)

    assert removals(plan) == [("B", ("Y",))]
    assert plan.merges == []


def test_name_claimed_by_two_rst_objects_is_ignored():
    plan = build_plan(
        [rst("A", "shared"), rst("B", "shared")],
        [octi("A"), octi("shared"), octi("B")],
        OPEN,
    )

    assert plan.resolutions() == []


def test_name_wins_over_an_alias_of_another_object():
    plan = build_plan([rst("A", "B"), rst("B")], [octi("A"), octi("B")], OPEN)

    assert plan.resolutions() == []


def test_protected_source_is_not_merged():
    policy = Policy(max_confidence=75, exclude_labels=frozenset({"MITRE"}))
    plan = build_plan(
        [rst("A", "B", "C", "D")],
        [
            octi("A"),
            octi("B", confidence_level=90),
            octi("C", labels=frozenset({"mitre"})),
            octi("D"),
        ],
        policy,
    )

    assert merges(plan) == [("A", ["D"])]
    assert sorted(plan.skipped) == [
        ("B", "higher confidence than the connector user"),
        ("C", "excluded label"),
    ]


def test_protected_target_blocks_the_merge():
    policy = Policy(max_confidence=100, exclude_labels=frozenset({"keep"}))
    plan = build_plan(
        [rst("A", "B")], [octi("A", labels=frozenset({"keep"})), octi("B")], policy
    )

    assert plan.merges == []
    assert plan.skipped == [("A", "excluded label")]


def test_author_allowlist():
    policy = Policy(max_confidence=100, allowed_authors=frozenset({"identity--1"}))
    plan = build_plan(
        [rst("A", "B")],
        [octi("A", author_id="identity--1"), octi("B", author_id="identity--2")],
        policy,
    )

    assert plan.merges == []
    assert plan.skipped == [("B", "author not allowed")]


def test_refused_split_holds_back_the_split_off_object():
    plan = build_plan(
        [rst("X"), rst("Y")],
        [octi("X", "Y", confidence_level=90)],
        Policy(max_confidence=75),
    )

    assert plan.removals == []
    assert plan.held_back == {"Y"}


def test_independent_conflicts_are_resolved_separately():
    plan = build_plan(
        [rst("A", "B"), rst("C", "D"), rst("X"), rst("Y"), rst("Z")],
        [octi("A"), octi("B"), octi("C"), octi("D"), octi("X", "Y"), octi("Z", "y")],
        OPEN,
    )

    names = [sorted(r.names) for r in plan.resolutions()]
    assert sorted(names) == [["A"], ["C"], ["X", "Y", "Z"]]


def test_needs_catalogue():
    assert not needs_catalogue([rst("A", "B")], [])
    assert not needs_catalogue([rst("A", "B")], [octi("a", "B")])
    assert needs_catalogue([rst("A", "B")], [octi("A"), octi("B")])
    assert needs_catalogue([rst("Y")], [octi("X", "Y")])


def test_entity_renamed_by_another_source_goes_back_to_its_threat():
    # MITRE Darkhotel, renamed to APT-C-60 by a source that shares one alias.
    catalogue = [rst("Darkhotel", "d1", "d2", "d3"), rst("Hunter", "APT-C-60")]
    entity = octi("APT-C-60", "Darkhotel", "d1", "d2", "d3")

    plan = build_plan(catalogue, [entity], OPEN)

    assert removals(plan) == [("APT-C-60", ("APT-C-60",))]
    assert plan.removals[0].new_name == "Darkhotel"
    assert plan.removals[0].names == {"Darkhotel", "Hunter"}


def test_name_is_kept_without_a_clear_majority():
    # NjRAT with 4 of 7 names from another threat is still NjRAT.
    catalogue = [rst("NjRAT", "n1", "n2"), rst("Houdini", "h1", "h2", "h3")]
    entity = octi("NjRAT", "n1", "n2", "Houdini", "h1", "h2", "h3")

    plan = build_plan(catalogue, [entity], OPEN)

    assert removals(plan) == [("NjRAT", ("Houdini", "h1", "h2", "h3"))]
    assert plan.removals[0].new_name is None


def test_entity_is_not_renamed_to_a_name_already_used():
    catalogue = [rst("Darkhotel", "d1", "d2"), rst("Hunter")]
    entities = [octi("Hunter", "d1", "d2"), octi("Darkhotel")]

    plan = build_plan(catalogue, entities, OPEN)

    assert removals(plan) == [("Hunter", ("d1", "d2"))]
    assert plan.removals[0].new_name is None


def test_two_entities_do_not_get_the_same_new_name():
    catalogue = [rst("K", "k1", "k2", "k3", "k4", "k5", "k6"), rst("A"), rst("B")]
    entities = [octi("A", "k1", "k2", "k3"), octi("B", "k4", "k5", "k6")]

    plan = build_plan(catalogue, entities, OPEN)

    assert [r.new_name for r in plan.removals] == ["K", None]


def test_unknown_name_stays_with_the_threat_that_owns_most_names():
    # OpenCTI renames it at the import, and keeps the unknown name as an alias.
    catalogue = [rst("Lazarus", "ZINC", "ATK3"), rst("Bluenoroff")]
    entity = octi("Lazarus Group", "Lazarus", "ZINC", "ATK3", "Bluenoroff")

    plan = build_plan(catalogue, [entity], OPEN)

    assert removals(plan) == [("Lazarus Group", ("Bluenoroff",))]
    assert plan.removals[0].new_name is None
    assert plan.outranked == {"Lazarus": [entity]}


def test_only_updated_entities_with_a_lower_confidence_are_outranked():
    policy = Policy(max_confidence=80, exclude_labels=frozenset({"manual"}))
    entities = [
        octi("A", confidence_level=80),
        octi("B", confidence_level=90),
        octi("C", labels=frozenset({"Manual"})),
        octi("D", confidence_level=75),
        octi("unknown"),
    ]

    plan = build_plan([rst("A"), rst("B"), rst("C"), rst("D")], entities, policy)

    assert plan.outranked == {"D": [entities[3]]}
