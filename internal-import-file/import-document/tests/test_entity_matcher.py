import random
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from reportimporter import entity_matcher
from reportimporter.constants import (
    ENTITY_CLASS,
    RESULT_FORMAT_CATEGORY,
    RESULT_FORMAT_MATCH,
    RESULT_FORMAT_TYPE,
)
from reportimporter.core import ReportImporter
from reportimporter.entity_matcher import EntityMatcher, fold_case
from reportimporter.models import Entity, EntityConfig, EntityPattern, Observable
from reportimporter.report_parser import ReportParser


def _entity(stix_id, *patterns, name="malware", omit_match_in=()):
    return Entity(
        name=name,
        stix_class=name,
        stix_id=stix_id,
        values=[value for value, _ in patterns],
        patterns=[EntityPattern(*pattern) for pattern in patterns],
        omit_match_in=list(omit_match_in),
    )


def _find_with_regexes(entities, text):
    """What the connector found before the matcher: one regex per name."""
    matches = {}
    for entity_index, entity in enumerate(entities):
        for value, case_sensitive in entity.patterns:
            flags = 0 if case_sensitive else re.IGNORECASE
            regex = re.compile(rf"\b{re.escape(value)}\b", flags)
            for match in regex.finditer(text):
                matches.setdefault(entity_index, []).append(
                    (match.group(), match.span())
                )
    return matches


def test_finds_a_name_as_a_whole_word_only():
    matcher = EntityMatcher([_entity("malware--1", ("Emotet", False))])

    assert matcher.find("Emotet, then EMOTET again") == {
        0: [("Emotet", (0, 6)), ("EMOTET", (13, 19))]
    }
    assert matcher.find("Emotetx and xEmotet and Emotet_1") == {}


def test_case_sensitive_alias_needs_the_exact_case():
    matcher = EntityMatcher([_entity("location--1", ("US", True))])

    assert matcher.find("Targets in the US") == {0: [("US", (15, 17))]}
    assert matcher.find("Most of us") == {}


def test_name_starting_with_a_non_word_character():
    # As with \b, ".NET" needs a word character before its dot.
    matcher = EntityMatcher([_entity("tool--1", (".NET", False))])

    assert matcher.find("a .NET loader") == {}
    assert matcher.find("ASP.NET loader") == {0: [(".NET", (3, 7))]}


def test_shared_and_nested_names_are_reported_for_every_entity():
    entities = [
        _entity("intrusion-set--1", ("Cozy Bear", False)),
        _entity("threat-actor--1", ("Bear", False)),
        _entity("malware--1", ("cozy bear", False)),
    ]

    assert EntityMatcher(entities).find("Cozy Bear strikes") == {
        0: [("Cozy Bear", (0, 9))],
        1: [("Bear", (5, 9))],
        2: [("Cozy Bear", (0, 9))],
    }


def test_occurrences_of_one_name_do_not_overlap():
    entities = [_entity("malware--1", ("a a", False))]

    assert EntityMatcher(entities).find("a a a") == _find_with_regexes(
        entities, "a a a"
    )


def test_offsets_stay_on_the_original_text_when_lower_case_is_longer():
    text = "İstanbul office hit by Emotet"
    assert len(text.lower()) != len(text)
    assert len(fold_case(text)) == len(text)

    matcher = EntityMatcher([_entity("malware--1", ("emotet", False))])

    assert matcher.find(text) == {0: [("Emotet", (23, 29))]}


@pytest.mark.parametrize("case_sensitive", [True, False])
def test_final_sigma_matches_whatever_the_rest_of_the_text(case_sensitive):
    # str.lower() folds a final Σ to ς, but only when the whole text has the
    # same length once lower-cased, which İ breaks.
    entities = [_entity("malware--1", ("ΛΑΟΣ", case_sensitive))]

    for text in ["ΛΑΟΣ Athens", "ΛΑΟΣ İstanbul"]:
        assert EntityMatcher(entities).find(text) == {0: [("ΛΑΟΣ", (0, 4))]}


@pytest.mark.parametrize(
    "name, text",
    [
        ("Istanbul", "İstanbul"),
        ("istanbul", "İSTANBUL"),
        ("sofacy", "ſofacy"),
        ("ΛΑΟΣ", "λαος"),
        ("ΛΑΟΣ", "λαοσ"),
        ("Kelvin", "Kelvin"),
    ],
)
def test_case_insensitive_matching_equates_what_re_ignorecase_did(name, text):
    entities = [_entity("malware--1", (name, False))]

    assert EntityMatcher(entities).find(text) == {0: [(text, (0, len(text)))]}
    assert _find_with_regexes(entities, text) == {0: [(text, (0, len(text)))]}


def test_case_folding_still_reads_the_private_re_casefix_table():
    # re._casefix is private: a Python upgrade may move or drop it. The
    # matcher then only logs a warning, so this test is what reports it.
    assert entity_matcher._EXTRA_CASES, (
        "re._casefix._EXTRA_CASES could not be imported: find where this "
        "Python keeps the characters re.IGNORECASE finds equal beyond lower case"
    )
    assert fold_case("ſ") == fold_case("s")


def test_every_case_group_is_equal_under_re_ignorecase():
    groups = {}
    for code in range(0x20000):
        groups.setdefault(fold_case(chr(code)), []).append(chr(code))

    for representative, members in groups.items():
        assert len(representative) == 1
        for member in members:
            assert re.fullmatch(re.escape(member), representative, re.IGNORECASE)
            assert re.fullmatch(re.escape(representative), member, re.IGNORECASE)


def test_no_entity_finds_nothing():
    assert EntityMatcher([]).find("Emotet") == {}


def test_empty_name_is_ignored():
    matcher = EntityMatcher([_entity("malware--1", ("", False), ("Emotet", False))])

    assert matcher.find("Emotet") == {0: [("Emotet", (0, 6))]}
    assert EntityMatcher([_entity("malware--2", ("", False))]).find("x") == {}


@pytest.mark.parametrize("seed", range(25))
def test_finds_what_one_regex_per_name_found(seed):
    rng = random.Random(seed)
    words = [
        "APT28",
        "Fancy Bear",
        "Bear",
        "fancy",
        "Sofacy",
        "C++",
        ".NET",
        "ASP.NET",
        "Lazarus Group",
        "lazarus",
        "Équipe",
        "équipe rouge",
        "Δέλτα",
        "US",
        "us",
        "at",
        "a_b",
        "x-1",
        "Turla",
        "Snake",
        "ΛΑΟΣ",
        "λαος",
        "İstanbul",
        "Istanbul",
        "ıd",
        "ſofacy",
        "Sofacy",
    ]
    entities = [
        _entity(
            f"malware--{index}",
            *[
                (rng.choice(words), rng.random() < 0.3)
                for _ in range(rng.randint(1, 3))
            ],
        )
        for index in range(15)
    ]
    separators = [" ", "  ", ", ", ".", "-", "_", "(", ")", "\n", "", "/"]
    text = "".join(
        rng.choice(words + ["the", "of", "1", "é", "ID", "Σ"]) + rng.choice(separators)
        for _ in range(300)
    )

    assert EntityMatcher(entities).find(text) == _find_with_regexes(entities, text)


def test_config_turns_names_and_aliases_into_patterns():
    config = EntityConfig(
        name="location",
        stix_class="location",
        fields="name\nx_opencti_aliases",
        exact_match_fields="x_opencti_aliases",
        exclude_values="unknown",
        custom_attributes="name",
    )

    entities = config.convert_to_entity(
        [
            {
                "standard_id": "location--1",
                "name": "France",
                "x_opencti_aliases": ["FR", "unknown"],
            },
            {"standard_id": "location--2", "name": "Unknown"},
        ],
        MagicMock(),
    )

    assert len(entities) == 1
    assert sorted(entities[0].patterns) == [("FR", True), ("France", False)]


def _build_parser(entities, entity_matcher=None):
    config_path = (
        Path(__file__).resolve().parent.parent
        / "src"
        / "reportimporter"
        / "config"
        / "observable_config.ini"
    )
    observables = ReportImporter._parse_config(str(config_path), Observable)
    return ReportParser(
        helper=MagicMock(),
        entity_list=entities,
        observable_list=observables,
        entity_matcher=entity_matcher,
    )


def test_parse_reports_a_named_entity():
    parser = _build_parser([_entity("malware--1", ("Emotet", False))])

    result = parser.parse("The Emotet loader was seen again.")

    assert isinstance(parser.entity_matcher, EntityMatcher)
    assert result["Emotet"][RESULT_FORMAT_TYPE] == ENTITY_CLASS
    assert result["Emotet"][RESULT_FORMAT_MATCH] == "malware--1"
    assert result["Emotet"][RESULT_FORMAT_CATEGORY] == "malware"


def test_parsers_can_share_one_matcher():
    entities = [_entity("malware--1", ("Emotet", False))]
    matcher = EntityMatcher(entities)

    first = _build_parser(entities, entity_matcher=matcher)
    second = _build_parser(entities, entity_matcher=matcher)

    assert first.entity_matcher is matcher
    assert second.entity_matcher is matcher
    assert first.parse("Emotet again.")["Emotet"][RESULT_FORMAT_MATCH] == "malware--1"
    assert second.parse("Still emotet.")["emotet"][RESULT_FORMAT_MATCH] == "malware--1"


def test_parse_uses_the_matcher_it_is_given():
    # The matcher looks for "Geodo" while the parser's own entity is named
    # "Emotet": what the parse finds shows which of the two it used.
    matcher = EntityMatcher([_entity("malware--1", ("Geodo", False))])
    parser = _build_parser(
        [_entity("malware--1", ("Emotet", False))], entity_matcher=matcher
    )

    result = parser.parse("Geodo, also called Emotet, was seen again.")

    assert result["Geodo"][RESULT_FORMAT_MATCH] == "malware--1"
    assert "Emotet" not in result


def test_parse_skips_a_name_inside_an_omitted_observable():
    parser = _build_parser(
        [
            _entity(
                "identity--1",
                ("Microsoft", False),
                name="identity",
                omit_match_in=["Domain-Name.value"],
            )
        ]
    )

    result = parser.parse("Phishing from microsoft-login.badsite.ru today.")

    assert "microsoft-login.badsite.ru" in result
    assert all(info[RESULT_FORMAT_TYPE] != ENTITY_CLASS for info in result.values())
