import copy
from datetime import datetime, timedelta, timezone

import pytest
from conftest import VALID_SETTINGS, settings_from
from connector import ConnectorState
from connector.data_processors import EntitiesProcessor
from connector.data_processors.entities_processor import (
    OPENCTI_EXTENSION,
    is_mitre_object,
)
from hc_intellab_client import DataApiPage

NOW = datetime(2026, 12, 15, 12, tzinfo=timezone.utc)
SYNCED_AT = "2026-12-15T11:59:00.000Z"

ACTOR = {
    "type": "threat-actor",
    "spec_version": "2.1",
    "id": "threat-actor--11111111-1111-5111-8111-111111111111",
    "name": "Demo APT",
}
IP = {
    "type": "ipv4-addr",
    "spec_version": "2.1",
    "id": "ipv4-addr--22222222-2222-5222-8222-222222222222",
    "value": "198.51.100.47",
}
MITRE_GROUP = {
    "type": "intrusion-set",
    "spec_version": "2.1",
    "id": "intrusion-set--6a2e693f-24e5-451a-9f88-b36a108e5662",
    "name": "APT1",
    "external_references": [{"source_name": "mitre-attack", "external_id": "G0006"}],
}
RELATIONSHIP = {
    "type": "relationship",
    "spec_version": "2.1",
    "id": "relationship--33333333-3333-5333-8333-333333333333",
    "relationship_type": "related-to",
    "source_ref": ACTOR["id"],
    "target_ref": MITRE_GROUP["id"],
}


def page(
    objects,
    offset=0,
    next_offset=None,
    total=None,
    deleted=None,
    updated_since=None,
    synced_at=SYNCED_AT,
):
    sync = {"syncedAt": synced_at, "updatedSince": updated_since}
    if deleted is not None:
        sync["deleted"] = deleted
    return DataApiPage.model_validate(
        {
            "type": "bundle",
            "id": "bundle--00000000-0000-4000-8000-000000000000",
            "objects": objects,
            "x_hc_pagination": {
                "total": total if total is not None else len(objects),
                "limit": 2,
                "offset": offset,
                "nextOffset": next_offset,
            },
            "x_hc_sync": sync,
        }
    )


class FakeClient:
    """Returns the given pages by offset and records each request.

    A one-entity request with `updated_since` (the deletions read before a full
    sync) gets `deletions_page`.
    """

    def __init__(self, pages, deletions_page=None):
        self.pages = {p.pagination.offset: p for p in pages}
        self.deletions_page = deletions_page
        self.calls = []

    def read_page(self, *, limit, offset=0, updated_since=None):
        self.calls.append(
            {"limit": limit, "offset": offset, "updated_since": updated_since}
        )
        if self.deletions_page is not None and limit == 1 and updated_since:
            return self.deletions_page
        result = self.pages[offset]
        if isinstance(result, Exception):
            raise result
        return result


@pytest.fixture
def make_processor(fake_logger):
    def make(pages, state=None, deletions="ignore", deletions_page=None):
        config = copy.deepcopy(VALID_SETTINGS)
        config["hc_intellab"]["deletions"] = deletions
        processor = EntitiesProcessor(now=lambda: NOW)
        processor.settings = settings_from(config)
        processor.state = state or ConnectorState()
        processor.post_init()
        processor.client = FakeClient(pages, deletions_page)
        type(processor).logger = fake_logger
        return processor

    return make


def run(processor):
    """What `BaseDataProcessor.process()` does, without sending anything."""
    return list(processor.transform(processor.collect()))


def test_mitre_objects_are_recognised():
    assert is_mitre_object(MITRE_GROUP)
    assert not is_mitre_object(ACTOR)
    assert not is_mitre_object(
        {**ACTOR, "external_references": [{"source_name": "mitre-attack"}]}
    )


def test_the_first_run_reads_every_page_and_sends_one_bundle_per_page(make_processor):
    processor = make_processor(
        [
            page([ACTOR, IP], offset=0, next_offset=2, total=3),
            page([RELATIONSHIP], offset=2, total=3),
        ]
    )

    bundles = run(processor)

    assert [call["offset"] for call in processor.client.calls] == [0, 2]
    assert all(call["updated_since"] is None for call in processor.client.calls)
    assert all(call["limit"] == 100 for call in processor.client.calls)
    assert len(bundles) == 2
    assert bundles[0][:2] == [processor.author, processor.tlp_marking]
    assert [o["id"] for o in bundles[0][2:]] == [ACTOR["id"], IP["id"]]


def test_the_checkpoint_is_saved_after_the_last_page(make_processor):
    processor = make_processor([page([ACTOR])])

    run(processor)

    synced_at = datetime(2026, 12, 15, 11, 59, tzinfo=timezone.utc)
    assert processor.state.last_synced_at == synced_at
    assert processor.state.last_full_sync_at == synced_at


def test_an_interrupted_sync_keeps_the_previous_checkpoint(make_processor):
    previous = datetime(2026, 12, 14, tzinfo=timezone.utc)
    state = ConnectorState(last_synced_at=previous, last_full_sync_at=previous)
    processor = make_processor(
        [page([ACTOR], offset=0, next_offset=2, total=3)],
        state=state,
    )
    processor.client.pages[2] = ConnectionError("network down")

    with pytest.raises(ConnectionError):
        run(processor)

    assert processor.state.last_synced_at == previous


def test_later_runs_only_read_what_changed(make_processor):
    last_sync = datetime(2026, 12, 15, 11, tzinfo=timezone.utc)
    last_full = datetime(2026, 12, 14, tzinfo=timezone.utc)
    state = ConnectorState(last_synced_at=last_sync, last_full_sync_at=last_full)
    processor = make_processor([page([ACTOR])], state=state)

    run(processor)

    assert processor.client.calls[0]["updated_since"] == last_sync
    assert (
        processor.state.last_full_sync_at == last_full
    ), "an incremental sync isn't a full one"
    assert processor.state.last_synced_at == datetime(
        2026, 12, 15, 11, 59, tzinfo=timezone.utc
    )


def test_a_full_sync_runs_again_after_the_full_sync_period(make_processor):
    state = ConnectorState(
        last_synced_at=NOW - timedelta(hours=1),
        last_full_sync_at=NOW - timedelta(days=7),
    )
    processor = make_processor([page([ACTOR])], state=state)

    run(processor)

    assert processor.client.calls[0]["updated_since"] is None
    assert processor.state.last_full_sync_at == datetime(
        2026, 12, 15, 11, 59, tzinfo=timezone.utc
    )


def test_an_empty_result_sends_nothing_but_saves_the_checkpoint(make_processor):
    processor = make_processor([page([])])

    assert run(processor) == []
    assert processor.state.last_synced_at is not None


def test_own_objects_get_the_author_and_marking(make_processor):
    processor = make_processor([page([ACTOR, IP, RELATIONSHIP])])

    actor, ip, relationship = run(processor)[0][2:]

    marking = processor.tlp_marking.id
    assert actor["created_by_ref"] == processor.author.id
    assert actor["object_marking_refs"] == [marking]
    assert relationship["created_by_ref"] == processor.author.id
    assert ip["object_marking_refs"] == [marking]
    assert "created_by_ref" not in ip, "observables take no author"


def test_mitre_objects_are_sent_unchanged(make_processor):
    processor = make_processor([page([MITRE_GROUP])])

    (group,) = run(processor)[0][2:]

    assert group == MITRE_GROUP


def test_the_api_objects_are_not_modified_in_place(make_processor):
    actor = dict(ACTOR)
    processor = make_processor([page([actor])])

    run(processor)

    assert "created_by_ref" not in processor.client.pages[0].objects[0]


DELETED = [
    {
        "id": "ent_9",
        "deletedAt": "2026-12-15T09:00:00.000Z",
        "stixId": "malware--99999999-9999-5999-8999-999999999999",
    }
]


def incremental_state():
    return ConnectorState(
        last_synced_at=datetime(2026, 12, 15, 11, tzinfo=timezone.utc),
        last_full_sync_at=datetime(2026, 12, 14, tzinfo=timezone.utc),
    )


def operations_in(bundles):
    """The OpenCTI operations sent, as (stix id, operation, field patch)."""
    found = []
    for objects in bundles:
        for stix_object in objects:
            if not isinstance(stix_object, dict):
                continue
            extension = stix_object.get("extensions", {}).get(OPENCTI_EXTENSION, {})
            if "opencti_operation" in extension:
                found.append(
                    (
                        stix_object["id"],
                        extension["opencti_operation"],
                        extension.get("opencti_field_patch"),
                    )
                )
    return found


def test_deletions_are_ignored_by_default(make_processor):
    processor = make_processor([page([], deleted=DELETED)], state=incremental_state())

    assert operations_in(run(processor)) == []


def test_deletions_can_revoke(make_processor):
    processor = make_processor(
        [page([], deleted=DELETED)], state=incremental_state(), deletions="revoke"
    )

    bundles = run(processor)

    assert operations_in(bundles) == [
        (DELETED[0]["stixId"], "patch", [{"key": "revoked", "value": [True]}])
    ]
    operation = bundles[0][-1]
    assert operation["type"] == "malware"
    assert bundles[0][:2] == [processor.author, processor.tlp_marking]


def test_deletions_can_delete(make_processor):
    processor = make_processor(
        [page([ACTOR], deleted=DELETED)], state=incremental_state(), deletions="delete"
    )

    bundles = run(processor)

    assert operations_in(bundles) == [(DELETED[0]["stixId"], "delete", None)]
    assert ACTOR["id"] in [o["id"] for o in bundles[0][2:]]


def test_deletions_are_only_read_from_the_first_page(make_processor):
    processor = make_processor(
        [
            page([ACTOR], offset=0, next_offset=2, total=2, deleted=DELETED),
            page([IP], offset=2, total=2, deleted=DELETED),
        ],
        state=incremental_state(),
        deletions="delete",
    )

    assert len(operations_in(run(processor))) == 1


def full_sync_due_state():
    return ConnectorState(
        last_synced_at=NOW - timedelta(hours=1),
        last_full_sync_at=NOW - timedelta(days=7),
    )


def test_a_full_sync_still_handles_the_deletions_since_the_last_sync(make_processor):
    state = full_sync_due_state()
    previous_sync = state.last_synced_at
    deletions_page = page(
        [IP], deleted=DELETED, updated_since=previous_sync.isoformat()
    )
    processor = make_processor(
        [page([ACTOR], synced_at="2026-12-15T11:59:30.000Z")],
        state=state,
        deletions="delete",
        deletions_page=deletions_page,
    )

    bundles = run(processor)

    assert processor.client.calls[0] == {
        "limit": 1,
        "offset": 0,
        "updated_since": previous_sync,
    }
    assert processor.client.calls[1]["updated_since"] is None, "then every entity"
    assert operations_in(bundles) == [(DELETED[0]["stixId"], "delete", None)]
    sent_ids = [o["id"] for objects in bundles for o in objects[2:]]
    assert IP["id"] not in sent_ids, "only the deletions of that request are kept"
    assert ACTOR["id"] in sent_ids
    # The checkpoint is the earlier syncedAt, of the deletions request
    synced_at = datetime(2026, 12, 15, 11, 59, tzinfo=timezone.utc)
    assert processor.state.last_synced_at == synced_at
    assert processor.state.last_full_sync_at == synced_at


def test_a_full_sync_reads_no_deletions_when_they_are_ignored(make_processor):
    processor = make_processor(
        [page([ACTOR])], state=full_sync_due_state(), deletions_page=page([])
    )

    run(processor)

    assert len(processor.client.calls) == 1
    assert processor.client.calls[0]["limit"] == 100


def test_the_first_full_sync_reads_no_deletions(make_processor):
    processor = make_processor(
        [page([ACTOR])], deletions="revoke", deletions_page=page([])
    )

    run(processor)

    assert len(processor.client.calls) == 1
