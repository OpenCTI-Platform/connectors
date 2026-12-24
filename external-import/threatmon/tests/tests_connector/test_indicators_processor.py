"""End-to-end runs of the connector against the mock TAXII server.

The real SDK pipeline runs (work manager, STIX conversion, state); only the
OpenCTI helper is a fake that records bundles and the stored state.
"""

from datetime import timedelta

import pytest
from conftest import ContainerKilled, make_settings, run_once
from connector import ConnectorState, ThreatMonConnector
from connector.data_processors import IndicatorsProcessor
from mock.mock_taxii import (
    ALL,
    COLLECTIONS,
    domain_indicator,
    hash_indicator,
    ip_indicator,
)
from threatmon_client import ThreatMonTaxiiClient, from_taxii_time

IP = "f438912e-d4a2-46cd-9c95-a36d62a07ef9"
C2 = "3f6872bf-f561-4b6a-9eb3-d6fe71d109a1"
SHA = "c51fc32b-7eee-4ac4-9a61-feb151a1c99e"
HASH = "7a39cf85164b4f3f25913113839b1a61633f0bc9bd45d6d9301a8753ea160afa"


def build_connector(mock, helper, **options):
    """A connector wired to the mock server and the fake helper."""
    settings = make_settings(taxii_url=mock.url, **options)
    client = ThreatMonTaxiiClient(
        api_root=mock.url, api_key="test-ioc-key", max_retries=0
    )
    processor = IndicatorsProcessor(client=client)
    state = ConnectorState()
    connector = ThreatMonConnector(
        settings=settings, state=state, data_processors=[processor]
    )
    state.inject_dependencies(helper)
    processor.inject_dependencies(settings=settings, helper=helper, state=state)
    processor.post_init()
    return connector, processor


def indicators(helper):
    return {obj["name"]: obj for obj in helper.sent_objects("indicator")}


def cursor(helper, collection_id):
    return helper.stored_state["taxii_collections"][collection_id]


def test_first_run_imports_every_collection_and_commits_the_cursors(
    mock_taxii, fake_helper
):
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now))
    mock_taxii.add(SHA, hash_indicator(HASH, mock_taxii.now))
    three_days_ago = mock_taxii.now - timedelta(days=3)
    # Added to the server before import_from (P1D): not read on the first run.
    mock_taxii.add(IP, ip_indicator("5.6.7.8", three_days_ago), added=three_days_ago)
    connector, _ = build_connector(mock_taxii, fake_helper)

    run_once(connector)

    assert set(indicators(fake_helper)) == {"1.2.3.4", HASH}
    assert len(mock_taxii.object_requests()) == len(COLLECTIONS)
    assert all(r["query"]["limit"] == "500" for r in mock_taxii.object_requests())
    for collection_id in COLLECTIONS:
        state = cursor(fake_helper, collection_id)
        # Next start = server time of the crawl - lookback (3 h), from the `Date` header.
        assert from_taxii_time(state["added_after"]) == mock_taxii.now - timedelta(
            hours=3
        )
        assert state["next"] is None
    assert fake_helper.stored_state["last_run"]
    works = fake_helper.api.work.works.values()
    assert [w["status"] for w in works] == ["done"]


def test_second_run_reads_from_the_cursor_and_does_not_resend(mock_taxii, fake_helper):
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now))
    connector, _ = build_connector(mock_taxii, fake_helper)
    run_once(connector)
    sent_after_first_run = len(fake_helper.sent_objects("indicator"))

    mock_taxii.now += timedelta(hours=1)
    mock_taxii.add(ALL, ip_indicator("9.9.9.9", mock_taxii.now))
    run_once(connector)

    expected = (mock_taxii.now - timedelta(hours=1)) - timedelta(hours=3)
    assert mock_taxii.object_requests(ALL)[-1]["query"][
        "added_after"
    ] == expected.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    # 1.2.3.4 is re-read by the lookback but not re-sent.
    names = [obj["name"] for obj in fake_helper.sent_objects("indicator")]
    assert len(names) == sent_after_first_run + 1 and names[-1] == "9.9.9.9"


def test_same_ioc_in_several_collections_is_sent_once(mock_taxii, fake_helper):
    for collection_id in (ALL, C2, SHA):
        mock_taxii.add(collection_id, hash_indicator(HASH, mock_taxii.now))
    connector, _ = build_connector(mock_taxii, fake_helper)
    run_once(connector)
    assert len(fake_helper.sent_objects("indicator")) == 1


def test_changed_details_are_sent_again(mock_taxii, fake_helper):
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now, score=31))
    connector, _ = build_connector(mock_taxii, fake_helper)
    run_once(connector)
    mock_taxii.now += timedelta(minutes=30)
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now, status="inactive"))
    run_once(connector)
    sent = fake_helper.sent_objects("indicator")
    assert len(sent) == 2 and sent[-1]["revoked"] is True
    assert sent[0]["id"] == sent[1]["id"]


def test_ioc_changing_back_to_an_earlier_state_is_sent_again(mock_taxii, fake_helper):
    # A, B, then A again: the last state must reach OpenCTI.
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now, score=31))
    connector, _ = build_connector(mock_taxii, fake_helper)
    run_once(connector)
    mock_taxii.now += timedelta(minutes=30)
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now, status="inactive"))
    run_once(connector)
    mock_taxii.now += timedelta(minutes=30)
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now, score=31))
    run_once(connector)
    sent = fake_helper.sent_objects("indicator")
    assert [bool(i.get("revoked")) for i in sent] == [False, True, False]


def test_older_version_read_later_does_not_overwrite_a_newer_one(
    mock_taxii, fake_helper
):
    newer = mock_taxii.now
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", newer, status="inactive"))
    connector, _ = build_connector(mock_taxii, fake_helper)
    run_once(connector)
    # An older version shows up afterwards (another collection, the lookback).
    mock_taxii.now += timedelta(minutes=10)
    older = ip_indicator("1.2.3.4", newer - timedelta(hours=1), score=31)
    mock_taxii.add(C2, older, added=mock_taxii.now)
    run_once(connector)
    sent = fake_helper.sent_objects("indicator")
    assert len(sent) == 1 and sent[0]["revoked"] is True


def test_newest_version_wins_when_one_page_holds_two(mock_taxii, fake_helper):
    # The page is in `added` order: the older version comes first here.
    now = mock_taxii.now
    old = ip_indicator("1.2.3.4", now - timedelta(hours=1), score=31)
    new = ip_indicator("1.2.3.4", now - timedelta(minutes=30), status="inactive")
    mock_taxii.add(ALL, old, added=now)
    mock_taxii.add(ALL, new, added=now - timedelta(minutes=5))
    connector, _ = build_connector(mock_taxii, fake_helper)
    run_once(connector)
    run_once(connector)  # the lookback reads both again: nothing more is sent
    sent = fake_helper.sent_objects("indicator")
    assert len(sent) == 1 and sent[0]["revoked"] is True


def test_page_budget_saves_the_server_cursor_and_the_next_run_resumes(
    mock_taxii, fake_helper
):
    for i in range(1200):
        mock_taxii.add(
            ALL,
            ip_indicator(
                f"10.{i // 250}.0.{i % 250 + 1}", mock_taxii.now - timedelta(seconds=i)
            ),
        )
    connector, _ = build_connector(
        mock_taxii,
        fake_helper,
        collections="All Threat Indicators",
        max_pages_per_run=2,
    )

    run_once(connector)
    assert len(fake_helper.sent_objects("indicator")) == 1000
    state = cursor(fake_helper, ALL)
    assert state["next"] and state["crawl_started_at"]

    run_once(connector)
    assert len({o["name"] for o in fake_helper.sent_objects("indicator")}) == 1200
    assert cursor(fake_helper, ALL)["next"] is None


def test_failing_collection_does_not_block_the_others_and_keeps_its_cursor(
    mock_taxii, fake_helper
):
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now))
    mock_taxii.add(IP, ip_indicator("5.6.7.8", mock_taxii.now))
    mock_taxii.fail_collections[IP] = 500
    connector, _ = build_connector(mock_taxii, fake_helper)

    run_once(connector)

    assert set(indicators(fake_helper)) == {"1.2.3.4"}
    failed_cursor = cursor(fake_helper, IP)
    assert failed_cursor["added_after"] < cursor(fake_helper, ALL)["added_after"]
    assert not fake_helper.stored_state.get("last_run")  # the run is not complete
    assert [w["status"] for w in fake_helper.api.work.works.values()] == ["error"]

    del mock_taxii.fail_collections[IP]
    run_once(connector)
    assert "5.6.7.8" in indicators(fake_helper)


@pytest.mark.parametrize("failure", ["network", "server-after-retries"])
def test_network_or_server_error_on_one_collection_does_not_stop_the_others(
    mock_taxii, fake_helper, failure
):
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now))
    mock_taxii.add(C2, ip_indicator("5.6.7.8", mock_taxii.now))
    if failure == "network":
        mock_taxii.drop_collections.add(IP)
    else:
        mock_taxii.fail_collections[IP] = 503
    # Retries on, like production.
    client = ThreatMonTaxiiClient(
        api_root=mock_taxii.url,
        api_key="test-ioc-key",
        max_retries=1,
        backoff_factor=0,
    )
    connector, processor = build_connector(mock_taxii, fake_helper)
    processor.client = client

    errors = run_once(connector)

    assert {"1.2.3.4", "5.6.7.8"} <= set(indicators(fake_helper))
    requested = {r["path"].split("/")[-3] for r in mock_taxii.object_requests()}
    assert requested == set(COLLECTIONS)
    codes = {type(e).code for e in errors}
    # The cause is reported with its own code, and the run as incomplete.
    cause = "api.connection" if failure == "network" else "api.server"
    assert codes == {cause, "api.unknown"}
    assert (
        cursor(fake_helper, IP)["added_after"] < cursor(fake_helper, ALL)["added_after"]
    )


def test_crash_while_sending_resumes_from_the_last_sent_page(mock_taxii, fake_helper):
    for i in range(1000):
        mock_taxii.add(
            ALL,
            ip_indicator(
                f"10.{i // 250}.1.{i % 250 + 1}", mock_taxii.now - timedelta(seconds=i)
            ),
        )
    connector, _ = build_connector(mock_taxii, fake_helper, collections=ALL)
    fake_helper.fail_send_on = {2}  # the second bundle (page 2) fails

    run_once(connector)
    assert len(fake_helper.sent_objects("indicator")) == 500
    state = cursor(fake_helper, ALL)
    assert state["next"]  # page 1 committed, page 2 not

    run_once(connector)
    names = [o["name"] for o in fake_helper.sent_objects("indicator")]
    assert (
        len(names) == 1000 and len(set(names)) == 1000
    )  # page 2 sent, page 1 not re-sent


def test_killed_container_resumes_from_the_last_sent_page(mock_taxii, fake_helper):
    for i in range(1500):
        mock_taxii.add(
            ALL,
            ip_indicator(
                f"10.{i // 250}.1.{i % 250 + 1}", mock_taxii.now - timedelta(seconds=i)
            ),
        )
    connector, _ = build_connector(mock_taxii, fake_helper, collections=ALL)
    fake_helper.kill_on = {3}
    with pytest.raises(ContainerKilled):
        run_once(connector)
    assert cursor(fake_helper, ALL)["next"]  # pages 1-2 saved before the kill

    restarted, _ = build_connector(mock_taxii, fake_helper, collections=ALL)
    run_once(restarted)
    names = [o["name"] for o in fake_helper.sent_objects("indicator")]
    assert len(names) == 1500 and len(set(names)) == 1500


def test_rejected_cursor_restarts_the_crawl(mock_taxii, fake_helper):
    for i in range(600):
        mock_taxii.add(
            ALL,
            ip_indicator(
                f"10.{i // 250}.2.{i % 250 + 1}", mock_taxii.now - timedelta(seconds=i)
            ),
        )
    connector, _ = build_connector(
        mock_taxii, fake_helper, collections=ALL, max_pages_per_run=1
    )
    run_once(connector)
    assert cursor(fake_helper, ALL)["next"]

    mock_taxii.reject_next = True
    run_once(connector)  # cursor refused -> restart from added_after (page 1 again)
    second_run = mock_taxii.object_requests(ALL)[1:]
    assert second_run[0]["query"].get("next")  # the saved cursor, refused (400)
    assert not second_run[1]["query"].get("next")  # restarted from the checkpoint
    assert (
        second_run[1]["query"]["added_after"] == second_run[0]["query"]["added_after"]
    )
    assert [w["status"] for w in fake_helper.api.work.works.values()] == ["done"]


def test_wrong_key_fails_the_run_without_moving_the_cursors(mock_taxii, fake_helper):
    mock_taxii.api_key = "renewed-key"
    connector, _ = build_connector(mock_taxii, fake_helper)
    errors = run_once(connector)
    # Reported to OpenCTI with the SDK code, although no work was created.
    assert [type(e).code for e in errors] == ["api.authentication"]
    assert not fake_helper.bundles
    assert not fake_helper.stored_state.get("last_run")
    # Stopped at the first request: the key is wrong for every collection.
    assert len(mock_taxii.object_requests()) == 1


def test_bad_objects_are_skipped_and_the_rest_imported(mock_taxii, fake_helper):
    mock_taxii.add(
        ALL,
        domain_indicator(
            "eGQfG1Ah2LBHoksjmXz30w==",
            mock_taxii.now,
            uid="00000000-0000-5000-8000-0000000000aa",
        ),
    )
    mock_taxii.add(ALL, {"type": "malware", "id": "malware--x"})
    mock_taxii.add(
        ALL,
        domain_indicator("0x252a8bd2319d8a555b872990601221b3a2053bce", mock_taxii.now),
    )
    connector, _ = build_connector(mock_taxii, fake_helper, collections=ALL)
    run_once(connector)
    assert len(fake_helper.sent_objects("cryptocurrency-wallet")) == 1
    assert len(fake_helper.sent_objects("indicator")) == 1


def test_every_bundle_carries_the_author_and_markings(mock_taxii, fake_helper):
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now, geo_location="DE"))
    connector, _ = build_connector(mock_taxii, fake_helper, collections=ALL)
    run_once(connector)
    bundle = fake_helper.bundles[0]
    ids = {obj["id"] for obj in bundle}
    author = [o for o in bundle if o["type"] == "identity"]
    assert author and author[0]["name"] == "ThreatMon"
    assert author[0]["external_references"][0]["url"] == "https://threatmon.io"
    for obj in bundle:
        for ref in [obj.get("created_by_ref"), *(obj.get("object_marking_refs") or [])]:
            if ref:
                assert ref in ids, f"{obj['type']} references {ref} outside the bundle"
        if obj["type"] == "relationship":
            assert obj["source_ref"] in ids and obj["target_ref"] in ids


@pytest.mark.parametrize("min_score, expected", [(0, 2), (50, 1)])
def test_min_score_filter(mock_taxii, fake_helper, min_score, expected):
    mock_taxii.add(ALL, ip_indicator("1.2.3.4", mock_taxii.now, score=31))
    mock_taxii.add(ALL, hash_indicator(HASH, mock_taxii.now, score=100))
    connector, _ = build_connector(
        mock_taxii, fake_helper, collections=ALL, min_score=min_score
    )
    run_once(connector)
    assert len(fake_helper.sent_objects("indicator")) == expected
