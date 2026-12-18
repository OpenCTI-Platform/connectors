from datetime import UTC, datetime, timedelta
from importlib.metadata import entry_points
from typing import Any

import pytest
from pydantic import ValidationError

from crowdstrike_actor.client import CrowdStrikeActorsClient, CrowdStrikeAPIError
from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.provider import (
    POLL_OVERLAP,
    CrowdStrikeActorsDataProvider,
)
from crowdstrike_actor.settings import CrowdStrikeActorsSettings
from tests.fakes import FakeIntel, envelope, ids_page

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
CURSOR = datetime(2026, 12, 1, tzinfo=UTC)
RECORD = {"id": 1, "name": "FANCY BEAR", "last_modified_date": 1765000000}


def provider(intel: FakeIntel, start_date: datetime | None = None) -> CrowdStrikeActorsDataProvider:
    return CrowdStrikeActorsDataProvider(
        client=CrowdStrikeActorsClient(intel), start_date=start_date, now=lambda: NOW
    )


def filters(intel: FakeIntel) -> list[Any]:
    return [kwargs["filter"] for name, kwargs in intel.calls if name == "query_actor_ids"]


def offsets(intel: FakeIntel) -> list[Any]:
    return [kwargs["offset"] for name, kwargs in intel.calls if name == "query_actor_ids"]


# --- poll_new_ids


def test_poll_one_page() -> None:
    intel = FakeIntel(actor_ids=[ids_page([1, 2, 3], total=3)])

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == ["1", "2", "3"]
    assert filters(intel) == [f"last_modified_date:>{int(CURSOR.timestamp())}"]
    assert intel.calls[0][1]["sort"] == "id|asc"


def test_poll_reads_every_page() -> None:
    intel = FakeIntel(
        actor_ids=[ids_page([1, 2], total=5), ids_page([3, 4], total=5), ids_page([5], total=5)]
    )

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == ["1", "2", "3", "4", "5"]
    assert offsets(intel) == [0, 2, 4]


def test_poll_returns_duplicate_ids_once() -> None:
    # Actor 3 changed during the poll, shifting actor 2 onto the next page.
    intel = FakeIntel(actor_ids=[ids_page([1, 2], total=4), ids_page([2, 4], total=4)])

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == ["1", "2", "4"]


def test_poll_stops_on_an_empty_page() -> None:
    intel = FakeIntel(actor_ids=[ids_page([1], total=3), ids_page([], total=3)])

    assert provider(intel).poll_new_ids(CURSOR).ids == ["1"]


def test_poll_error_on_second_page_raises() -> None:
    intel = FakeIntel(
        actor_ids=[ids_page([1, 2], total=4), envelope(500, errors=[{"message": "boom"}])]
    )

    with pytest.raises(CrowdStrikeAPIError):
        provider(intel).poll_new_ids(CURSOR)


def test_next_cursor_is_poll_start_minus_overlap() -> None:
    intel = FakeIntel(actor_ids=[ids_page([], total=0)])

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == []
    assert result.next_cursor == NOW - POLL_OVERLAP


def test_first_run_uses_the_configured_start_date() -> None:
    start = datetime(2026, 6, 1)  # no time zone: taken as UTC
    intel = FakeIntel(actor_ids=[ids_page([], total=0)])

    provider(intel, start_date=start).poll_new_ids(None)

    assert filters(intel) == [
        f"last_modified_date:>{int(start.replace(tzinfo=UTC).timestamp())}"
    ]


def test_first_run_without_start_date_looks_back_30_days() -> None:
    intel = FakeIntel(actor_ids=[ids_page([], total=0)])

    provider(intel).poll_new_ids(None)

    assert filters(intel) == [
        f"last_modified_date:>{int((NOW - timedelta(days=30)).timestamp())}"
    ]


# --- extract


def test_extract_known_actor() -> None:
    intel = FakeIntel(
        actor_entities=envelope(resources=[RECORD]),
        mitre_attacks=envelope(resources=["actor_TA0001_T1190"]),
    )

    actor = provider(intel).extract("1")

    assert actor.id == 1
    assert actor.name == "FANCY BEAR"
    assert actor.ttp_ids == ["actor_TA0001_T1190"]


def test_extract_unknown_actor_raises() -> None:
    intel = FakeIntel(actor_entities=envelope(resources=[]))

    with pytest.raises(CrowdStrikeAPIError):
        provider(intel).extract("999")


def test_extract_permission_denied_on_techniques_gives_no_techniques() -> None:
    intel = FakeIntel(
        actor_entities=envelope(resources=[RECORD]),
        mitre_attacks=envelope(403, errors=[{"message": "denied"}]),
    )

    assert provider(intel).extract("1").ttp_ids == []


def test_extract_other_error_on_techniques_raises() -> None:
    intel = FakeIntel(
        actor_entities=envelope(resources=[RECORD]),
        mitre_attacks=envelope(500, errors=[{"message": "boom"}]),
    )

    with pytest.raises(CrowdStrikeAPIError):
        provider(intel).extract("1")


def test_extract_invalid_record_raises() -> None:
    intel = FakeIntel(
        actor_entities=envelope(resources=[{"id": 1, "last_modified_date": 1765000000}]),
        mitre_attacks=envelope(resources=[]),
    )

    with pytest.raises(ValidationError):
        provider(intel).extract("1")


# --- construction and transform


def test_get_settings_type() -> None:
    assert CrowdStrikeActorsDataProvider.get_settings_type() is CrowdStrikeActorsSettings


def test_entry_point() -> None:
    [entry] = entry_points(group="stix_data_providers", name="crowdstrike-actor")

    assert entry.load() is CrowdStrikeActorsDataProvider


def test_from_settings() -> None:
    settings = CrowdStrikeActorsSettings(
        client_id="an-id",
        client_secret="a-secret",
        actor_start_date=datetime(2026, 1, 1, tzinfo=UTC),
    )

    built = CrowdStrikeActorsDataProvider.from_settings(settings)

    assert isinstance(built.client, CrowdStrikeActorsClient)
    assert built.start_date == datetime(2026, 1, 1, tzinfo=UTC)


def test_transformer_gives_a_bundle() -> None:
    actor = CrowdStrikeActor.model_validate(RECORD)

    bundle = provider(FakeIntel()).transform(actor)

    assert [obj["type"] for obj in bundle.objects] == ["intrusion-set"]
    assert bundle.objects[0]["name"] == "FANCY BEAR"


def test_name_names_the_source_and_the_stream() -> None:
    assert provider(FakeIntel()).name == "CrowdStrike actors"
