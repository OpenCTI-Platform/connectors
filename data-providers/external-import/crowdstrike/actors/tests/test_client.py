import pytest

from crowdstrike_actors.client import CrowdStrikeActorsClient, CrowdStrikeAPIError
from tests.fakes import FakeIntel, envelope, ids_page


def test_query_actor_ids_returns_ids_as_strings_and_total() -> None:
    intel = FakeIntel(actor_ids=[ids_page([1, 2], total=5)])

    page = CrowdStrikeActorsClient(intel).query_actor_ids("f", "id|asc", 2, 0)

    assert page.ids == ["1", "2"]
    assert page.total == 5
    assert intel.calls == [
        ("query_actor_ids", {"filter": "f", "sort": "id|asc", "limit": 2, "offset": 0})
    ]


def test_error_status_raises_with_message() -> None:
    intel = FakeIntel(
        actor_ids=[envelope(500, errors=[{"code": 500, "message": "boom"}])]
    )

    with pytest.raises(CrowdStrikeAPIError) as error:
        CrowdStrikeActorsClient(intel).query_actor_ids("f", "id|asc", 2, 0)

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
    intel = FakeIntel(actor_ids=[response])

    with pytest.raises(CrowdStrikeAPIError) as error:
        CrowdStrikeActorsClient(intel).query_actor_ids("f", "id|asc", 2, 0)

    assert error.value.status_code == 401


def test_missing_total_raises() -> None:
    intel = FakeIntel(actor_ids=[envelope(resources=[1], meta={})])

    with pytest.raises(CrowdStrikeAPIError):
        CrowdStrikeActorsClient(intel).query_actor_ids("f", "id|asc", 2, 0)


def test_get_actor_returns_the_record() -> None:
    intel = FakeIntel(actor_entities=envelope(resources=[{"id": 1, "name": "A"}]))

    record = CrowdStrikeActorsClient(intel).get_actor("1")

    assert record == {"id": 1, "name": "A"}
    assert intel.calls == [("get_actor_entities", {"ids": ["1"], "fields": "__full__"})]


def test_get_actor_unknown_id_raises() -> None:
    intel = FakeIntel(actor_entities=envelope(resources=[]))

    with pytest.raises(CrowdStrikeAPIError, match="not found"):
        CrowdStrikeActorsClient(intel).get_actor("999")


def test_query_mitre_attacks_returns_technique_ids() -> None:
    intel = FakeIntel(mitre_attacks=envelope(resources=["actor_TA0001_T1190"]))

    assert CrowdStrikeActorsClient(intel).query_mitre_attacks("1") == ["actor_TA0001_T1190"]


def test_query_mitre_attacks_permission_denied_gives_empty_list() -> None:
    intel = FakeIntel(mitre_attacks=envelope(403, errors=[{"message": "denied"}]))

    assert CrowdStrikeActorsClient(intel).query_mitre_attacks("1") == []


def test_query_mitre_attacks_other_error_raises() -> None:
    intel = FakeIntel(mitre_attacks=envelope(500, errors=[{"message": "boom"}]))

    with pytest.raises(CrowdStrikeAPIError):
        CrowdStrikeActorsClient(intel).query_mitre_attacks("1")
