"""Tests for the reading of the `configurations` of a CVE record (#9067)."""

import pytest
from src.services.utils import DeclaredCriteria, criteria_keys

from tests.conftest import make_configuration, make_vulnerability

PATTERN = "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"


def _read(*configurations: object) -> DeclaredCriteria | None:
    vulnerability = make_vulnerability(
        "CVE-2024-0001", configurations=list(configurations)
    )
    return DeclaredCriteria.from_cve(vulnerability["cve"])


@pytest.mark.parametrize("cve", [{}, {"configurations": None}, {"configurations": []}])
def test_no_configurations_is_not_an_empty_declaration(cve):
    """A record not analysed yet declares nothing, not even an empty set."""
    assert DeclaredCriteria.from_cve(cve) is None


def test_configurations_without_vulnerable_criteria():
    declared = _read(
        make_configuration([{"matchCriteriaId": "OS", "vulnerable": False}])
    )

    assert declared == DeclaredCriteria(
        vulnerable=frozenset(), not_vulnerable=frozenset({"OS"})
    )


@pytest.mark.parametrize("first", [True, False])
def test_vulnerable_in_one_configuration_wins(first):
    """The order of the configurations does not matter."""
    declared = _read(
        make_configuration([{"matchCriteriaId": "A", "vulnerable": first}]),
        make_configuration([{"matchCriteriaId": "A", "vulnerable": not first}]),
    )

    assert "A" in declared.vulnerable


def test_criteria_keys_distinguish_version_bounds():
    """The same pattern with other version bounds is another criteria."""
    below_2 = criteria_keys({"criteria": PATTERN, "versionEndExcluding": "2.0"})
    up_to_2 = criteria_keys({"criteria": PATTERN, "versionEndIncluding": "2.0"})
    below_3 = criteria_keys({"criteria": PATTERN, "versionEndExcluding": "3.0"})

    assert len(below_2 | up_to_2 | below_3) == 3
    assert criteria_keys({"versionEndExcluding": "2.0"}) == frozenset()


@pytest.mark.parametrize("flag", [{}, {"vulnerable": None}, {"vulnerable": "yes"}])
def test_entry_without_usable_flag_is_kept(flag):
    declared = _read(make_configuration([{"matchCriteriaId": "A", **flag}]))

    assert declared.vulnerable == {"A"}
    assert declared.unflagged == 1
    assert declared.unreadable == 0


def test_entry_without_flag_does_not_override_an_explicit_not_vulnerable():
    declared = _read(
        make_configuration(
            [{"matchCriteriaId": "A"}, {"matchCriteriaId": "A", "vulnerable": False}]
        )
    )

    assert declared.vulnerable == frozenset()
    assert declared.unflagged == 0


@pytest.mark.parametrize(
    "malformed",
    [
        None,
        "text",
        {},
        {"nodes": None},
        {"nodes": ["text"]},
        {"nodes": [{}]},
        {"nodes": [{"cpeMatch": "text"}]},
        {"nodes": [{"cpeMatch": [None]}]},
        {"nodes": [{"cpeMatch": [{"vulnerable": True}]}]},
        {"nodes": [{"cpeMatch": [{"vulnerable": True, "matchCriteriaId": 1}]}]},
    ],
)
def test_malformed_entry_is_counted_and_does_not_hide_the_others(malformed):
    declared = _read(
        malformed, make_configuration([{"matchCriteriaId": "A", "vulnerable": True}])
    )

    assert declared.vulnerable == {"A"}
    assert declared.unreadable == 1


def test_configurations_of_the_wrong_type_declare_nothing_vulnerable():
    declared = DeclaredCriteria.from_cve({"configurations": {"nodes": []}})

    assert declared.vulnerable == frozenset()
    assert declared.unreadable == 1
