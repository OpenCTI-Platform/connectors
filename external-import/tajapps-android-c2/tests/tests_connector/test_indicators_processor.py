"""Tests of the import: what is fetched, when, and what the checkpoints become."""

from typing import Any

import pytest
from conftest import date, free_row, real_time_row
from connector import ConnectorState
from connectors_sdk import (
    ApiServerError,
    ApiUnauthorizedError,
)
from connectors_sdk.models import File, Indicator, IPV4Address
from tajapps_client import FreeFeed, InvalidCursorError, RealTimePage


def set_free_feed(
    processor: Any, rows: list, withdrawn: list | None = None, at="2026-12-28T10:00:00Z"
) -> None:
    feed = FreeFeed.model_validate(
        {"generated_at": at, "iocs": rows, "withdrawn": withdrawn or []}
    )
    processor.free_feed_client.get_feed = lambda: feed


def set_real_time(processor: Any, pages: dict[str, list]) -> list[dict[str, Any]]:
    """Answer each collection with its pages, in order. Return the calls received."""
    calls: list[dict[str, Any]] = []

    def get_page(collection: str, **kwargs: Any) -> RealTimePage:
        calls.append({"collection": collection, **kwargs})
        answer = pages[collection].pop(0)
        if isinstance(answer, Exception):
            raise answer
        return RealTimePage.model_validate(answer)

    processor.real_time_client.get_page = get_page
    return calls


def page(
    rows: list, next_cursor: str | None = None, resume: str | None = "end"
) -> dict:
    return {"indicators": rows, "next": next_cursor, "resume": resume}


def values(batches: Any) -> list[str]:
    return [indicator.value for batch in batches for indicator in batch]


# ----------------------------------------------------------------------- free feed


def test_first_run_imports_what_was_published_and_withdrawn(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    set_free_feed(
        processor,
        [
            free_row("new.example.com"),
            free_row("old.example.com", public_at="2026-11-01T00:00:00Z"),
        ],
        withdrawn=[
            {
                "value": "gone.example.com",
                "type": "domain",
                "class": "c2",
                "withdrawn_at": "2026-12-27T00:00:00Z",
            }
        ],
    )

    assert values(processor.collect()) == ["new.example.com", "gone.example.com"]
    assert processor.state.free_feed_checkpoint == date("2026-12-28T10:00:00")


def test_next_runs_import_changes_and_withdrawals_only(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    set_free_feed(processor, [free_row()])
    list(processor.collect())

    set_free_feed(
        processor,
        [
            free_row("same.example.com"),
            free_row("changed.example.com", updated_at="2026-12-28T11:00:00Z"),
        ],
        withdrawn=[
            {
                "value": value,
                "type": "domain",
                "class": "c2",
                "withdrawn_at": withdrawn_at,
            }
            for value, withdrawn_at in (
                ("before.example.com", "2026-12-28T09:00:00Z"),
                ("now.example.com", "2026-12-28T11:00:00Z"),
            )
        ],
        at="2026-12-28T11:00:00Z",
    )

    assert values(processor.collect()) == ["changed.example.com", "now.example.com"]


def test_an_unchanged_file_imports_nothing(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    set_free_feed(processor, [free_row()])

    assert values(processor.collect()) == ["c2.example.com"]
    assert values(processor.collect()) == []


def test_filters_on_class_and_country(make_processor):
    processor = make_processor(
        import_since="2026-12-01T00:00:00Z",
        indicator_classes="c2",
        target_countries="TR",
    )
    set_free_feed(
        processor,
        [
            free_row("india.example.com"),
            free_row("turkey.example.com", countries=["IN", "TR"]),
            free_row("site.example.com", **{"class": "delivery", "countries": ["TR"]}),
        ],
    )

    assert values(processor.collect()) == ["turkey.example.com"]


def test_changing_a_setting_imports_the_feed_again(make_processor):
    first = make_processor(import_since="2026-12-01T00:00:00Z", target_countries="TR")
    set_free_feed(first, [free_row()])
    assert values(first.collect()) == []

    second = make_processor(state=first.state, import_since="2026-12-01T00:00:00Z")
    set_free_feed(second, [free_row()])
    assert values(second.collect()) == ["c2.example.com"]


def test_a_row_that_is_not_understood_is_skipped(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    set_free_feed(processor, [free_row("x", type="asn"), {"value": "y"}, free_row()])

    assert values(processor.collect()) == ["c2.example.com"]
    assert [m[0] for m in processor.logger.messages].count("warning") == 2


def test_a_failed_download_is_not_hidden(make_processor):
    processor = make_processor()

    def fail() -> None:
        raise ApiServerError("down")

    processor.free_feed_client.get_feed = fail
    with pytest.raises(ApiServerError):
        list(processor.collect())
    assert processor.state.free_feed_checkpoint is None


@pytest.mark.parametrize("field", ["public_at", "updated_at"])
def test_a_row_with_a_bad_date_is_skipped(make_processor, field):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    if field == "updated_at":
        processor.state.selection = processor._selection()
        processor.state.free_feed_checkpoint = date("2026-12-01T00:00:00")
    set_free_feed(processor, [free_row("bad.example.com", **{field: "?"}), free_row()])

    assert values(processor.collect()) == ["c2.example.com"]
    assert "warning" in [message[0] for message in processor.logger.messages]
    assert processor.state.free_feed_checkpoint == date("2026-12-28T10:00:00")


@pytest.mark.parametrize(
    "changed",
    [
        {"create_observables": False},
        {"free_feed_url": "https://mirror.example/all.json"},
        {"indicator_classes": "c2"},
        {"target_countries": "IN"},
    ],
)
def test_any_setting_that_changes_the_result_imports_the_feed_again(
    make_processor, changed
):
    before = make_processor()
    after = make_processor(**changed)

    assert before._selection() != after._selection()


def test_an_import_after_a_change_of_settings_applies_the_withdrawals(make_processor):
    withdrawn = {
        "value": "gone.example.com",
        "type": "domain",
        "class": "c2",
        "withdrawn_at": "2026-12-20T00:00:00Z",
    }
    state = ConnectorState(
        selection="other settings", last_run=date("2026-12-28T09:00:00")
    )
    processor = make_processor(state=state, import_since="2026-12-01T00:00:00Z")
    set_free_feed(processor, [free_row()], withdrawn=[withdrawn])

    assert values(processor.collect()) == ["c2.example.com", "gone.example.com"]


@pytest.mark.parametrize("missing", ["last_run", "everything"])
def test_a_failed_first_run_or_a_reset_still_applies_the_withdrawals(
    make_processor, missing
):
    state = ConnectorState()
    if missing == "last_run":  # bundles were sent, then the run failed
        state.selection = make_processor()._selection()
    processor = make_processor(state=state)
    withdrawn = {
        "value": "gone.example.com",
        "type": "domain",
        "class": "c2",
        "withdrawn_at": "2026-12-20T00:00:00Z",
    }
    set_free_feed(processor, [], withdrawn=[withdrawn])

    assert values(processor.collect()) == ["gone.example.com"]


def test_a_date_without_a_time_zone_does_not_stop_the_others(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    naive = free_row(
        "naive.example.com",
        status="historical",
        first_seen="2026-12-01T10:00:00",
        last_seen="2026-12-05T10:00:00",
    )
    set_free_feed(processor, [naive, free_row()], at="2026-12-28T10:00:00")

    (bundle,) = processor.transform(processor.collect())

    names = [o.name for o in bundle if isinstance(o, Indicator)]
    assert names == ["naive.example.com", "c2.example.com"]
    assert processor.state.free_feed_checkpoint == date("2026-12-28T10:00:00")


# ----------------------------------------------------------------------- real time


def test_real_time_follows_the_pages_and_resumes_at_the_end(make_processor):
    state = ConnectorState()
    processor = make_processor(state=state, api_key="tcf_test")
    calls = set_real_time(
        processor,
        {
            "live": [
                page([real_time_row("1.example.com")], next_cursor="p2"),
                page([real_time_row("2.example.com")], resume="live-end"),
            ],
            "historical": [page([], resume=None)],
        },
    )

    assert values(processor.collect()) == ["1.example.com", "2.example.com"]
    assert [call["cursor"] for call in calls] == [None, "p2", None]
    assert state.live_cursor == "live-end"
    assert state.historical_cursor is None

    calls = set_real_time(
        processor,
        {"live": [page([], resume="live-end")], "historical": [page([])]},
    )
    assert values(processor.collect()) == []
    assert calls[0]["cursor"] == "live-end"


def test_withdrawals_are_applied_on_every_run(make_processor):
    processor = make_processor(api_key="tcf_test")
    withdrawn = real_time_row("fp.example.com", revoked=True, state="revoked")
    set_real_time(processor, {"live": [page([withdrawn])], "historical": [page([])]})
    assert values(processor.collect()) == ["fp.example.com"]

    processor.state.last_run = date("2026-12-28T09:00:00")  # saved by the SDK
    set_real_time(processor, {"live": [page([withdrawn])], "historical": [page([])]})
    assert values(processor.collect()) == ["fp.example.com"]


def test_real_time_applies_the_withdrawals_after_a_change_of_settings(make_processor):
    state = ConnectorState(
        selection="other settings",
        live_cursor="old",
        last_run=date("2026-12-28T09:00:00"),
    )
    processor = make_processor(state=state, api_key="tcf_test")
    withdrawn = real_time_row("fp.example.com", revoked=True, state="revoked")
    calls = set_real_time(
        processor, {"live": [page([withdrawn])], "historical": [page([])]}
    )

    assert values(processor.collect()) == ["fp.example.com"]
    assert calls[0]["cursor"] is None


def test_a_refused_cursor_starts_again_from_the_date(make_processor):
    processor = make_processor(api_key="tcf_test")
    processor.state.selection = processor._selection()
    processor.state.live_cursor = "old"
    calls = set_real_time(
        processor,
        {
            "live": [InvalidCursorError("bad"), page([real_time_row()])],
            "historical": [page([])],
        },
    )

    assert values(processor.collect()) == ["c2.example.com"]
    assert [call["cursor"] for call in calls][:2] == ["old", None]


def test_a_refused_key_is_explained_and_the_checkpoints_stay(make_processor):
    processor = make_processor(api_key="tcf_test")
    set_real_time(processor, {"live": [ApiUnauthorizedError("401")]})

    with pytest.raises(ApiUnauthorizedError):
        list(processor.collect())
    level, message, _ = processor.logger.messages[-1]
    assert level == "error" and "API key was refused" in message
    assert processor.state.live_cursor is None


def test_adding_a_key_changes_the_source_and_never_stores_the_key(make_processor):
    free = make_processor(import_since="2026-12-01T00:00:00Z")
    set_free_feed(free, [free_row()])
    list(free.collect())

    paid = make_processor(state=free.state, api_key="tcf_secret")
    set_real_time(paid, {"live": [page([real_time_row()])], "historical": [page([])]})
    assert values(paid.collect()) == ["c2.example.com"]
    assert paid.state.free_feed_checkpoint is None
    assert "tcf_secret" not in str(paid.state.to_json())
    assert "tcf_secret" not in str(paid.logger.messages)


# ----------------------------------------------------------------------- transform


def test_a_batch_is_one_bundle_without_duplicates(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    apk = free_row("a" * 64, type="sha256", **{"class": "payload"})
    set_free_feed(processor, [free_row(), free_row("d.example.com"), apk])

    bundles = list(processor.transform(processor.collect()))

    assert len(bundles) == 1
    ids = [stix_object.id for stix_object in bundles[0]]
    assert len(ids) == len(set(ids))
    files = [o for o in bundles[0] if isinstance(o, File)]
    assert [f.score for f in files] == [95]  # the full object, not the end of a link


def test_an_address_live_on_one_port_stays_live(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    set_free_feed(
        processor,
        [
            free_row("192.0.2.1:4444", type="ip:port", status="historical"),
            free_row("192.0.2.1:5555", type="ip:port"),
        ],
    )

    (bundle,) = processor.transform(processor.collect())

    assert [o.score for o in bundle if isinstance(o, IPV4Address)] == [95]
    assert sorted(o.score for o in bundle if isinstance(o, Indicator)) == [20, 95]


def test_one_bad_value_does_not_stop_the_others(make_processor):
    processor = make_processor(import_since="2026-12-01T00:00:00Z")
    set_free_feed(processor, [free_row("192.0.2.1:http", type="ip:port"), free_row()])

    (bundle,) = processor.transform(processor.collect())

    assert [o.name for o in bundle if isinstance(o, Indicator)] == ["c2.example.com"]


def test_nothing_to_send_gives_no_bundle(make_processor):
    processor = make_processor()

    assert list(processor.transform([[]])) == []
