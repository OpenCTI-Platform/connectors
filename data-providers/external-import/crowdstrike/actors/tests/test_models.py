import pytest
from pydantic import ValidationError

from crowdstrike_actors.models import CrowdStrikeActor

RECORD = {
    "id": 12345,
    "name": "FANCY BEAR",
    "slug": "fancy-bear",
    "last_modified_date": 1765000000,
    "created_date": 1400000000,
    "motivations": [{"id": 1, "slug": "state-sponsored", "value": "State-Sponsored"}],
}


def test_valid_record() -> None:
    actor = CrowdStrikeActor.model_validate(RECORD)

    assert actor.id == 12345
    assert actor.name == "FANCY BEAR"
    assert actor.last_modified_date.year == 2025
    assert actor.ttp_ids == []


def test_missing_name_raises() -> None:
    record = {key: value for key, value in RECORD.items() if key != "name"}

    with pytest.raises(ValidationError):
        CrowdStrikeActor.model_validate(record)


def test_unknown_field_is_kept() -> None:
    actor = CrowdStrikeActor.model_validate(RECORD)

    assert actor.model_extra is not None
    assert actor.model_extra["motivations"][0]["slug"] == "state-sponsored"
