from typing import Any

import pytest
from pydantic import ValidationError

from crowdstrike_actor.models import CrowdStrikeActor


def slug_value(id: int, slug: str, value: str) -> dict[str, Any]:
    return {"id": id, "slug": slug, "value": value}


RECORD: dict[str, Any] = {
    "id": 12345,
    "name": "FANCY BEAR",
    "slug": "fancy-bear",
    "last_modified_date": 1765000000,
    "created_date": 1400000000,
    "url": "https://falcon.crowdstrike.com/intelligence/actors/fancy-bear/",
    "description": "An adversary.",
    "rich_text_description": "<p>An adversary.</p>",
    "short_description": "Short.",
    "known_as": "APT28, Sofacy",
    "first_activity_date": 1200000000,
    "last_activity_date": 1700000000,
    "actor_type": "targeted",
    "motivations": [slug_value(1, "state-sponsored", "State-Sponsored")],
    "origins": [slug_value(2, "ru", "Russian Federation")],
    "target_countries": [slug_value(3, "us", "United States")],
    "target_industries": [slug_value(4, "government", "Government")],
    "target_regions": [slug_value(5, "europe", "Europe")],
    "objectives": [slug_value(6, "espionage", "Espionage")],
    "capability": slug_value(7, "above-average", "Above Average"),
    "capabilities": [],
    "uses_threats": [{"family_name": "X-Agent"}],
    "develops_threats": [{"family_name": "Zebrocy"}],
    "kill_chain": {"delivery": "Spear phishing", "rich_text_delivery": "<p>Spear phishing</p>"},
    "ecrime_kill_chain": {"monetization": "None", "rich_text_victims": "<p>Many</p>"},
    "image": {"url": "https://example.com/image.png"},
    "thumbnail": {"url": "https://example.com/thumb.png"},
    "active": True,
    "notify_users": False,
    "status": "active",
    "animal_classifier": "BEAR",
    "entitlements": [],
    "group": {},
    "region": {},
    "sells_threats": [],
    "supports": [],
    "is_supported_by": [],
    "has_subgroup": [],
    "is_subgroup_of": [],
    "has_successor": [],
    "is_successor_of": [],
    "in_reports": [],
    "uses_vulnerabilities": [],
    "recent_alerting": 0,
    "description_length": 13,
    "uses_threats_count": 1,
    "develops_threats_count": 1,
    "in_reports_count": 0,
    "ttp_ids": ["fancy-bear_TA0001_T1566"],
}

REQUIRED = {"id": 12345, "name": "FANCY BEAR", "last_modified_date": 1765000000}


def test_valid_record() -> None:
    actor = CrowdStrikeActor.model_validate(RECORD)

    assert actor.id == 12345
    assert actor.name == "FANCY BEAR"
    assert actor.last_modified_date.year == 2025
    assert actor.ttp_ids == ["fancy-bear_TA0001_T1566"]


def test_valid_record_with_every_typed_field() -> None:
    actor = CrowdStrikeActor.model_validate(RECORD)

    assert actor.model_extra == {}
    assert actor.created_date is not None and actor.created_date.year == 2014
    assert actor.first_activity_date is not None and actor.first_activity_date.year == 2008
    assert actor.last_activity_date is not None
    assert actor.known_as == "APT28, Sofacy"
    assert actor.motivations[0].value == "State-Sponsored"
    assert actor.origins[0].slug == "ru"
    assert actor.target_countries[0].value == "United States"
    assert actor.target_industries[0].id == 4
    assert actor.target_regions[0].slug == "europe"
    assert actor.objectives[0].value == "Espionage"
    assert actor.capability is not None and actor.capability.slug == "above-average"
    assert actor.uses_threats[0].family_name == "X-Agent"
    assert actor.develops_threats[0].family_name == "Zebrocy"
    assert actor.kill_chain is not None and actor.kill_chain.delivery == "Spear phishing"
    assert actor.ecrime_kill_chain is not None
    assert actor.ecrime_kill_chain.rich_text_victims == "<p>Many</p>"
    assert actor.image is not None and actor.image.url == "https://example.com/image.png"
    assert actor.thumbnail is not None
    assert actor.active is True
    assert actor.animal_classifier == "BEAR"
    assert actor.uses_threats_count == 1


def test_valid_record_with_only_required_fields() -> None:
    actor = CrowdStrikeActor.model_validate(REQUIRED)

    assert actor.ttp_ids == []
    assert actor.description is None
    assert actor.known_as is None
    assert actor.first_activity_date is None
    assert actor.motivations == []
    assert actor.uses_threats == []
    assert actor.kill_chain is None
    assert actor.capability is None


def test_zero_activity_date_means_unknown() -> None:
    actor = CrowdStrikeActor.model_validate(
        {**REQUIRED, "first_activity_date": 0, "last_activity_date": 0}
    )

    assert actor.first_activity_date is None
    assert actor.last_activity_date is None


def test_null_lists_are_empty() -> None:
    actor = CrowdStrikeActor.model_validate(
        {**REQUIRED, "motivations": None, "target_countries": None, "uses_threats": None}
    )

    assert actor.motivations == []
    assert actor.target_countries == []
    assert actor.uses_threats == []


def test_missing_name_raises() -> None:
    record = {key: value for key, value in RECORD.items() if key != "name"}

    with pytest.raises(ValidationError):
        CrowdStrikeActor.model_validate(record)


def test_unknown_field_is_kept() -> None:
    actor = CrowdStrikeActor.model_validate(
        {**RECORD, "motivations_v2": [{"slug": "state-sponsored"}]}
    )

    assert actor.model_extra is not None
    assert actor.model_extra["motivations_v2"][0]["slug"] == "state-sponsored"


def test_unknown_nested_field_is_kept() -> None:
    actor = CrowdStrikeActor.model_validate(
        {**REQUIRED, "origins": [{"slug": "ru", "value": "Russia", "parent": "europe"}]}
    )

    assert actor.origins[0].model_extra == {"parent": "europe"}
