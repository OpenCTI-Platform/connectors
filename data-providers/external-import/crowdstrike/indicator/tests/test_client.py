import pytest

from crowdstrike_indicator.client import CrowdStrikeAPIError, CrowdStrikeIndicatorsClient
from tests.fakes import FakeIntel, envelope, ids_page

ACTOR_FILTER = "(name:'FANCYBEAR')"


def test_query_indicator_ids_returns_ids_and_total() -> None:
    intel = FakeIntel(indicator_ids=[ids_page(["domain_a", "url_b"], total=5)])

    page = CrowdStrikeIndicatorsClient(intel).query_indicator_ids("f", "id|asc", 2)

    assert page.ids == ["domain_a", "url_b"]
    assert page.total == 5
    assert intel.calls == [
        ("query_indicator_ids", {"filter": "f", "sort": "id|asc", "limit": 2})
    ]


def test_error_status_raises_with_message() -> None:
    intel = FakeIntel(
        indicator_ids=[envelope(500, errors=[{"code": 500, "message": "boom"}])]
    )

    with pytest.raises(CrowdStrikeAPIError) as error:
        CrowdStrikeIndicatorsClient(intel).query_indicator_ids("f", "id|asc", 2)

    assert error.value.status_code == 500
    assert "boom" in str(error.value)


@pytest.mark.parametrize(
    "response",
    [
        {"status_code": 401},  # no body
        envelope(401),  # no errors
        envelope(401, errors=None),
        envelope(401, errors={"message": "not a list"}),
        envelope(401, errors=["not a dict"]),
    ],
)
def test_error_without_usable_message_still_raises(response: dict[str, object]) -> None:
    intel = FakeIntel(indicator_ids=[response])

    with pytest.raises(CrowdStrikeAPIError) as error:
        CrowdStrikeIndicatorsClient(intel).query_indicator_ids("f", "id|asc", 2)

    assert error.value.status_code == 401


def test_missing_total_raises() -> None:
    intel = FakeIntel(indicator_ids=[envelope(resources=["domain_a"], meta={})])

    with pytest.raises(CrowdStrikeAPIError):
        CrowdStrikeIndicatorsClient(intel).query_indicator_ids("f", "id|asc", 2)


def test_resources_not_a_list_raises() -> None:
    intel = FakeIntel(
        indicator_ids=[envelope(resources="domain_a", meta={"pagination": {"total": 1}})]
    )

    with pytest.raises(CrowdStrikeAPIError):
        CrowdStrikeIndicatorsClient(intel).query_indicator_ids("f", "id|asc", 2)


def test_get_indicator_returns_the_record() -> None:
    record = {"id": "domain_a", "indicator": "a", "last_updated": 1}
    intel = FakeIntel(indicator_entities=envelope(resources=[record]))

    assert CrowdStrikeIndicatorsClient(intel).get_indicator("domain_a") == record
    assert intel.calls == [("get_indicator_entities", {"ids": ["domain_a"]})]


def test_get_indicator_unknown_id_raises() -> None:
    # The real API answers 200 with no resource and a "Not Found" error.
    intel = FakeIntel(
        indicator_entities=envelope(resources=[], errors=[{"code": 404, "message": "Not Found"}])
    )

    with pytest.raises(CrowdStrikeAPIError, match="not found") as error:
        CrowdStrikeIndicatorsClient(intel).get_indicator("domain_unknown")

    assert error.value.status_code == 404


def test_query_actors_by_name_sends_the_connector_request() -> None:
    actor = {"id": 1, "name": "FANCY BEAR"}
    intel = FakeIntel(actor_entities={ACTOR_FILTER: envelope(resources=[actor])})

    assert CrowdStrikeIndicatorsClient(intel).query_actors_by_name("FANCYBEAR") == [actor]
    assert intel.calls == [
        (
            "query_actor_entities",
            {
                "parameters": {
                    "filter": ACTOR_FILTER,
                    "limit": 100,
                    "offset": 0,
                    "sort": "created_date|desc",
                    "fields": "__full__",
                }
            },
        )
    ]


def test_query_actors_by_name_escapes_quotes() -> None:
    intel = FakeIntel()

    CrowdStrikeIndicatorsClient(intel).query_actors_by_name("O'BEAR")

    assert intel.calls[0][1]["parameters"]["filter"] == "(name:'O\\'BEAR')"


def test_query_actors_by_name_permission_denied_gives_empty_list() -> None:
    intel = FakeIntel(
        actor_entities={ACTOR_FILTER: envelope(403, errors=[{"message": "denied"}])}
    )

    assert CrowdStrikeIndicatorsClient(intel).query_actors_by_name("FANCYBEAR") == []


def test_query_actors_by_name_other_error_raises() -> None:
    intel = FakeIntel(
        actor_entities={ACTOR_FILTER: envelope(500, errors=[{"message": "boom"}])}
    )

    with pytest.raises(CrowdStrikeAPIError):
        CrowdStrikeIndicatorsClient(intel).query_actors_by_name("FANCYBEAR")
