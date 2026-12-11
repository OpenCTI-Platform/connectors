from datetime import UTC, datetime, timedelta
from importlib.metadata import entry_points
from typing import Any

import pytest
from stix2 import Bundle
from pydantic import ValidationError

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.client import CrowdStrikeAPIError, CrowdStrikeIndicatorsClient
from crowdstrike_indicator.provider import (
    POLL_OVERLAP,
    CrowdStrikeIndicatorsDataProvider,
)
from crowdstrike_indicator.settings import CrowdStrikeIndicatorsSettings
from tests.fakes import FakeIntel, envelope, ids_page

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)
CURSOR = datetime(2026, 12, 1, tzinfo=UTC)
SINCE = f"last_updated:>{int(CURSOR.timestamp())}"
RECORD: dict[str, Any] = {
    "id": "domain_evil.example",
    "indicator": "evil.example",
    "last_updated": 1765000100,
    "actors": ["FANCYBEAR"],
}
FANCY_BEAR = {"id": 1, "name": "FANCY BEAR", "slug": "fancy-bear"}
ACTOR_FILTER = "(name:'FANCYBEAR')"


def provider(
    intel: FakeIntel,
    start_date: datetime | None = None,
    exclude_types: list[str] | None = None,
) -> CrowdStrikeIndicatorsDataProvider:
    return CrowdStrikeIndicatorsDataProvider(
        client=CrowdStrikeIndicatorsClient(intel),
        start_date=start_date,
        exclude_types=exclude_types,
        now=lambda: NOW,
    )


def filters(intel: FakeIntel) -> list[Any]:
    return [kwargs["filter"] for name, kwargs in intel.calls if name == "query_indicator_ids"]


def actor_calls(intel: FakeIntel) -> int:
    return sum(1 for name, _ in intel.calls if name == "query_actor_entities")


# --- poll_new_ids


def test_poll_one_page() -> None:
    intel = FakeIntel(indicator_ids=[ids_page(["domain_a", "domain_b", "url_c"], total=3)])

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == ["domain_a", "domain_b", "url_c"]
    assert filters(intel) == [SINCE]
    assert intel.calls[0][1]["sort"] == "id|asc"
    assert intel.calls[0][1]["limit"] == 10000


def test_poll_excludes_the_configured_types() -> None:
    intel = FakeIntel(indicator_ids=[ids_page([], total=0)])

    provider(intel, exclude_types=["hash_md5", "username"]).poll_new_ids(CURSOR)

    assert filters(intel) == [f"{SINCE}+type:!['hash_md5','username']"]


def test_poll_pages_by_the_last_id_of_each_page() -> None:
    intel = FakeIntel(
        indicator_ids=[
            ids_page(["a", "b"], total=5),
            ids_page(["c", "d"], total=3),
            ids_page(["e"], total=1),
        ]
    )

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == ["a", "b", "c", "d", "e"]
    assert filters(intel) == [SINCE, f"{SINCE}+id:>'b'", f"{SINCE}+id:>'d'"]


def test_poll_does_not_stop_on_a_short_page() -> None:
    # The source may cap the page size: only the total ends the result set.
    intel = FakeIntel(indicator_ids=[ids_page(["a"], total=2), ids_page(["b"], total=1)])

    assert provider(intel).poll_new_ids(CURSOR).ids == ["a", "b"]


def test_poll_escapes_quotes_in_the_last_id() -> None:
    intel = FakeIntel(
        indicator_ids=[ids_page(["url_http://x/'a"], total=2), ids_page(["url_z"], total=1)]
    )

    provider(intel).poll_new_ids(CURSOR)

    assert filters(intel)[1] == f"{SINCE}+id:>'url_http://x/\\'a'"


def test_poll_returns_duplicate_ids_once() -> None:
    intel = FakeIntel(indicator_ids=[ids_page(["a", "b"], total=4), ids_page(["b", "c"], total=2)])

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == ["a", "b", "c"]


def test_poll_stops_on_an_empty_page() -> None:
    intel = FakeIntel(indicator_ids=[ids_page(["a"], total=3), ids_page([], total=2)])

    assert provider(intel).poll_new_ids(CURSOR).ids == ["a"]


def test_poll_raises_when_paging_does_not_advance() -> None:
    intel = FakeIntel(indicator_ids=[ids_page(["a", "b"], total=4), ids_page(["b"], total=2)])

    with pytest.raises(CrowdStrikeAPIError, match="does not advance"):
        provider(intel).poll_new_ids(CURSOR)


def test_poll_error_on_second_page_raises() -> None:
    intel = FakeIntel(
        indicator_ids=[ids_page(["a", "b"], total=4), envelope(500, errors=[{"message": "boom"}])]
    )

    with pytest.raises(CrowdStrikeAPIError):
        provider(intel).poll_new_ids(CURSOR)


def test_next_cursor_is_poll_start_minus_overlap() -> None:
    intel = FakeIntel(indicator_ids=[ids_page([], total=0)])

    result = provider(intel).poll_new_ids(CURSOR)

    assert result.ids == []
    assert result.next_cursor == NOW - POLL_OVERLAP


def test_first_run_uses_the_configured_start_date() -> None:
    start = datetime(2026, 6, 1)  # no time zone: taken as UTC
    intel = FakeIntel(indicator_ids=[ids_page([], total=0)])

    provider(intel, start_date=start).poll_new_ids(None)

    assert filters(intel) == [f"last_updated:>{int(start.replace(tzinfo=UTC).timestamp())}"]


def test_first_run_without_start_date_looks_back_30_days() -> None:
    intel = FakeIntel(indicator_ids=[ids_page([], total=0)])

    provider(intel).poll_new_ids(None)

    assert filters(intel) == [f"last_updated:>{int((NOW - timedelta(days=30)).timestamp())}"]


# --- extract


def test_extract_known_indicator_with_its_actors() -> None:
    intel = FakeIntel(
        indicator_entities=envelope(resources=[RECORD]),
        actor_entities={
            ACTOR_FILTER: envelope(resources=[{"id": 2, "name": "OTHER"}, FANCY_BEAR])
        },
    )

    indicator = provider(intel).extract("domain_evil.example")

    assert indicator.id == "domain_evil.example"
    assert indicator.actors == ["FANCYBEAR"]
    # The exact name match wins over the most recent actor.
    assert [actor.id for actor in indicator.resolved_actors] == [1]


def test_extract_takes_the_most_recent_actor_without_exact_match() -> None:
    intel = FakeIntel(
        indicator_entities=envelope(resources=[RECORD]),
        actor_entities={ACTOR_FILTER: envelope(resources=[{"id": 2, "name": "B"}, {"id": 3}])},
    )

    assert [a.id for a in provider(intel).extract("domain_evil.example").resolved_actors] == [2]


def test_extract_resolves_each_actor_name_once() -> None:
    intel = FakeIntel(
        indicator_entities=envelope(resources=[RECORD]),
        actor_entities={ACTOR_FILTER: envelope(resources=[FANCY_BEAR])},
    )
    built = provider(intel)

    built.extract("domain_evil.example")
    built.extract("domain_evil.example")

    assert actor_calls(intel) == 1


def test_extract_unresolved_actor_is_left_out() -> None:
    intel = FakeIntel(indicator_entities=envelope(resources=[RECORD]))

    assert provider(intel).extract("domain_evil.example").resolved_actors == []


def test_extract_unknown_indicator_raises() -> None:
    intel = FakeIntel(indicator_entities=envelope(resources=[], errors=[{"message": "Not Found"}]))

    with pytest.raises(CrowdStrikeAPIError):
        provider(intel).extract("domain_unknown")


def test_extract_permission_denied_on_actors_gives_no_actors() -> None:
    intel = FakeIntel(
        indicator_entities=envelope(resources=[RECORD]),
        actor_entities={ACTOR_FILTER: envelope(403, errors=[{"message": "denied"}])},
    )

    indicator = provider(intel).extract("domain_evil.example")

    assert indicator.actors == ["FANCYBEAR"]
    assert indicator.resolved_actors == []


def test_extract_other_error_on_actors_raises() -> None:
    intel = FakeIntel(
        indicator_entities=envelope(resources=[RECORD]),
        actor_entities={ACTOR_FILTER: envelope(500, errors=[{"message": "boom"}])},
    )

    with pytest.raises(CrowdStrikeAPIError):
        provider(intel).extract("domain_evil.example")


def test_extract_invalid_record_raises() -> None:
    intel = FakeIntel(
        indicator_entities=envelope(resources=[{"id": "domain_a", "last_updated": 1765000100}])
    )

    with pytest.raises(ValidationError):
        provider(intel).extract("domain_a")


# --- construction and transform


def test_get_settings_type() -> None:
    assert CrowdStrikeIndicatorsDataProvider.get_settings_type() is CrowdStrikeIndicatorsSettings


def test_entry_point() -> None:
    [entry] = entry_points(group="stix_data_providers", name="crowdstrike-indicator")

    assert entry.load() is CrowdStrikeIndicatorsDataProvider


def test_from_settings() -> None:
    settings = CrowdStrikeIndicatorsSettings(
        client_id="an-id",
        client_secret="a-secret",
        indicator_exclude_types=["password"],
        indicator_start_date=datetime(2026, 1, 1, tzinfo=UTC),
    )

    built = CrowdStrikeIndicatorsDataProvider.from_settings(settings)

    assert isinstance(built.client, CrowdStrikeIndicatorsClient)
    assert built.start_date == datetime(2026, 1, 1, tzinfo=UTC)
    assert built.exclude_types == ["password"]


def test_transform_gives_a_bundle() -> None:
    record = {**RECORD, "type": "domain", "published_date": 1765000000}

    bundle = provider(FakeIntel()).transform(CrowdStrikeIndicator.model_validate(record))

    assert isinstance(bundle, Bundle)
    assert {obj["type"] for obj in bundle.objects} == {"indicator", "domain-name", "relationship"}


def test_name_names_the_source_and_the_stream() -> None:
    assert provider(FakeIntel()).name == "CrowdStrike indicators"
