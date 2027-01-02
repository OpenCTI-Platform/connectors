from conftest import FAMILY_ID, PANEL_ID, make_rule, make_rule_set
from connector.sync import build_plan

CATEGORIES = ["offensive-tool"]


def plan(previous, current, categories=CATEGORIES, previous_categories=CATEGORIES):
    return build_plan(current, categories, previous, previous_categories)


def test_first_run_sends_the_active_rules_of_the_selected_categories():
    current = make_rule_set(
        make_rule(),
        make_rule(PANEL_ID, category="cms"),
        make_rule("11111111-1111-4111-8111-111111111111", status="deprecated"),
    )

    result = build_plan(current, CATEGORIES)

    assert [rule.id for rule in result.updated] == [FAMILY_ID]
    assert result.revoked == []


def test_only_new_and_edited_rules_are_sent():
    previous = make_rule_set(make_rule())
    current = make_rule_set(make_rule(), make_rule(PANEL_ID))

    assert [rule.id for rule in plan(previous, current).updated] == [PANEL_ID]
    assert (
        plan(previous, make_rule_set(make_rule(title="New"))).updated[0].title == "New"
    )


def test_removed_and_deprecated_rules_are_revoked():
    previous = make_rule_set(make_rule(), make_rule(PANEL_ID))
    current = make_rule_set(make_rule(status="deprecated"))

    result = plan(previous, current)

    assert sorted(rule.id for rule in result.revoked) == sorted([FAMILY_ID, PANEL_ID])
    assert result.updated == []


def test_a_rule_that_became_unreadable_is_not_revoked():
    previous = make_rule_set(make_rule())
    current = make_rule_set("title: [")

    assert plan(previous, current).revoked == []


def test_dropping_a_category_revokes_nothing():
    rules = make_rule_set(make_rule())

    result = plan(rules, rules, categories=["c2"])

    assert result.updated == [] and result.revoked == []


def test_adding_a_category_sends_its_rules():
    rules = make_rule_set(make_rule(), make_rule(PANEL_ID, category="cms"))

    result = plan(rules, rules, categories=["offensive-tool", "cms"])

    assert [rule.id for rule in result.updated] == [PANEL_ID]


def test_a_reinstated_rule_is_sent_again():
    previous = make_rule_set(make_rule(status="deprecated"))
    current = make_rule_set(make_rule())

    assert [rule.id for rule in plan(previous, current).updated] == [FAMILY_ID]
