from athar_client import RuleSet
from conftest import FAMILY_ID, make_rule, make_tarball


def test_only_rule_files_are_read():
    rule_set = RuleSet.from_tarball(
        make_tarball(
            {"rules/c2/a.yml": make_rule(), "docs/b.yml": "x: 1", "rules/a.md": "#"}
        )
    )

    assert list(rule_set.rules) == [FAMILY_ID]
    assert rule_set.invalid == {}
    assert rule_set.rules[FAMILY_ID].content == make_rule()


def test_invalid_and_duplicate_rules_are_reported():
    rule_set = RuleSet.from_tarball(
        make_tarball(
            {
                "rules/a.yml": make_rule(),
                "rules/b.yml": make_rule(),
                "rules/c.yml": "title: [",
                "rules/d.yml": make_rule().replace("confidence: high", ""),
            }
        )
    )

    assert list(rule_set.rules) == [FAMILY_ID]
    assert sorted(rule_set.invalid) == ["rules/b.yml", "rules/c.yml", "rules/d.yml"]
