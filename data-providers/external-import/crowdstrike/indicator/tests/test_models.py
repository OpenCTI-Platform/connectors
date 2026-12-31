from typing import Any

import pytest
from pydantic import ValidationError

from crowdstrike_indicator.models import CrowdStrikeIndicator

ACTOR: dict[str, Any] = {
    "id": 12345,
    "name": "FANCY BEAR",
    "slug": "fancy-bear",
    "url": "https://falcon.crowdstrike.com/intelligence/actors/fancy-bear/",
    "description": "An adversary.",
    "short_description": "Short.",
    "known_as": "APT28, Sofacy",
    "aliases": ["Sednit"],
    "first_activity_date": 1200000000,
    "last_activity_date": 0,
    "last_modified_date": 1765000000,
    "motivations": [{"id": 1, "slug": "state-sponsored", "value": "State-Sponsored"}],
    "objectives": [{"id": 2, "slug": "espionage", "value": "Espionage"}],
    "rich_text_description": "<p>An adversary.</p>",
    "actor_type": "targeted",
    "created_date": 1400000000,
    "active": True,
    "notify_users": False,
    "status": "active",
    "animal_classifier": "BEAR",
    "origins": [{"id": 3, "slug": "ru", "value": "Russian Federation"}],
    "target_countries": [{"id": 4, "slug": "us", "value": "United States"}],
    "target_industries": [{"id": 5, "slug": "government", "value": "Government"}],
    "target_regions": [{"id": 6, "slug": "europe", "value": "Europe"}],
    "capability": {"id": 7, "slug": "above-average", "value": "Above Average"},
    "capabilities": [],
    "kill_chain": {"delivery": "Spear phishing"},
    "ecrime_kill_chain": {"victims": "Many"},
    "image": {"url": "https://example.com/image.png"},
    "thumbnail": {"url": "https://example.com/thumb.png"},
    "uses_threats": [{"family_name": "X-Agent"}],
    "develops_threats": [],
}

RECORD: dict[str, Any] = {
    "id": "domain_evil.example",
    "indicator": "evil.example",
    "last_updated": 1765000100,
    "_marker": "1765000100abc",
    "type": "domain",
    "published_date": 1765000000,
    "deleted": False,
    "malicious_confidence": "high",
    "labels": [
        {"name": "MaliciousConfidence/High", "created_on": 1765000000, "last_valid_on": 1765000100}
    ],
    "threat_types": ["Criminal"],
    "domain_types": ["ActorControlled"],
    "ip_address_types": [],
    "actors": ["FANCYBEAR"],
    "kill_chains": ["C2"],
    "targets": ["Government"],
    "vulnerabilities": ["CVE-2023-1234"],
    "malware_families": ["X-Agent"],
    "reports": ["CSIT-23001"],
    "relations": [
        {
            "id": "ip_address_192.0.2.1",
            "indicator": "192.0.2.1",
            "type": "ip_address",
            "created_date": 1765000000,
            "last_valid_date": 1765000100,
        }
    ],
    "resolved_actors": [ACTOR],
}

REQUIRED = {"id": "domain_evil.example", "indicator": "evil.example", "last_updated": 1765000100}


def test_valid_record() -> None:
    indicator = CrowdStrikeIndicator.model_validate(RECORD)

    assert indicator.id == "domain_evil.example"
    assert indicator.indicator == "evil.example"
    assert indicator.last_updated.year == 2025


def test_valid_record_with_every_typed_field() -> None:
    indicator = CrowdStrikeIndicator.model_validate(RECORD)

    assert indicator.model_extra == {}
    assert indicator.marker == "1765000100abc"
    assert indicator.type == "domain"
    assert indicator.published_date is not None and indicator.published_date.year == 2025
    assert indicator.deleted is False
    assert indicator.malicious_confidence == "high"
    assert indicator.labels[0].name == "MaliciousConfidence/High"
    assert indicator.labels[0].created_on is not None
    assert indicator.labels[0].last_valid_on is not None
    assert indicator.threat_types == ["Criminal"]
    assert indicator.domain_types == ["ActorControlled"]
    assert indicator.actors == ["FANCYBEAR"]
    assert indicator.kill_chains == ["C2"]
    assert indicator.targets == ["Government"]
    assert indicator.vulnerabilities == ["CVE-2023-1234"]
    assert indicator.malware_families == ["X-Agent"]
    assert indicator.reports == ["CSIT-23001"]
    relation = indicator.relations[0]
    assert relation.id == "ip_address_192.0.2.1"
    assert relation.indicator == "192.0.2.1"
    assert relation.type == "ip_address"
    assert relation.created_date is not None and relation.last_valid_date is not None
    actor = indicator.resolved_actors[0]
    assert actor.model_extra == {}
    assert actor.id == 12345
    assert actor.name == "FANCY BEAR"
    assert actor.slug == "fancy-bear"
    assert actor.known_as == "APT28, Sofacy"
    assert actor.aliases == ["Sednit"]
    assert actor.first_activity_date is not None and actor.first_activity_date.year == 2008
    assert actor.last_activity_date is None  # 0 means unknown
    assert actor.motivations[0].value == "State-Sponsored"
    assert actor.objectives[0].slug == "espionage"
    assert actor.created_date is not None and actor.created_date.year == 2014
    assert actor.origins[0].slug == "ru"
    assert actor.target_countries[0].value == "United States"
    assert actor.target_industries[0].id == 5
    assert actor.target_regions[0].slug == "europe"
    assert actor.capability == {"id": 7, "slug": "above-average", "value": "Above Average"}
    assert actor.animal_classifier == "BEAR"
    assert actor.uses_threats == [{"family_name": "X-Agent"}]


def test_marker_is_dumped_under_its_api_name() -> None:
    indicator = CrowdStrikeIndicator.model_validate(RECORD)

    assert indicator.model_dump(by_alias=True)["_marker"] == "1765000100abc"


def test_valid_record_with_only_required_fields() -> None:
    indicator = CrowdStrikeIndicator.model_validate(REQUIRED)

    assert indicator.marker is None
    assert indicator.type is None
    assert indicator.published_date is None
    assert indicator.labels == []
    assert indicator.actors == []
    assert indicator.relations == []
    assert indicator.resolved_actors == []


def test_null_lists_are_empty() -> None:
    indicator = CrowdStrikeIndicator.model_validate(
        {**REQUIRED, "labels": None, "actors": None, "kill_chains": None, "relations": None}
    )

    assert indicator.labels == []
    assert indicator.actors == []
    assert indicator.kill_chains == []
    assert indicator.relations == []


@pytest.mark.parametrize("field", ["id", "indicator", "last_updated"])
def test_missing_required_field_raises(field: str) -> None:
    record = {key: value for key, value in RECORD.items() if key != field}

    with pytest.raises(ValidationError):
        CrowdStrikeIndicator.model_validate(record)


def test_unknown_field_is_kept() -> None:
    indicator = CrowdStrikeIndicator.model_validate({**RECORD, "scope": "global"})

    assert indicator.model_extra == {"scope": "global"}


def test_unknown_nested_field_is_kept() -> None:
    indicator = CrowdStrikeIndicator.model_validate(
        {**REQUIRED, "labels": [{"name": "Malware/Emotet", "source": "x"}]}
    )

    assert indicator.labels[0].model_extra == {"source": "x"}
