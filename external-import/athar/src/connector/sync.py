"""Decide what to send, from the previous rule set and the current one."""

from dataclasses import dataclass, field

from athar_client import Rule, RuleSet


@dataclass
class SyncPlan:
    """Rules to create or update, and rules Athar has withdrawn."""

    updated: list[Rule] = field(default_factory=list)
    revoked: list[Rule] = field(default_factory=list)


def select(rule_set: RuleSet, categories: list[str]) -> dict[str, Rule]:
    """Active rules of the chosen categories."""
    return {
        rule.id: rule
        for rule in rule_set.rules.values()
        if rule.is_active and rule.category in categories
    }


def build_plan(
    current: RuleSet,
    categories: list[str],
    previous: RuleSet | None = None,
    previous_categories: list[str] | None = None,
) -> SyncPlan:
    """Compare two rule sets.

    Without `previous`, every selected rule is sent. A rule that only left the
    selection, because its category is no longer imported, is not revoked.
    """
    selected = select(current, categories)
    if previous is None:
        return SyncPlan(updated=list(selected.values()))

    before = select(previous, previous_categories or [])
    plan = SyncPlan(
        updated=[
            rule
            for rule_id, rule in selected.items()
            if rule_id not in before or before[rule_id].content != rule.content
        ]
    )
    for rule_id, rule in before.items():
        now = current.rules.get(rule_id)
        # A file that became unreadable is not a withdrawn rule
        if now is None and rule.path in current.invalid:
            continue
        if now is None or not now.is_active:
            plan.revoked.append(rule)
    return plan
