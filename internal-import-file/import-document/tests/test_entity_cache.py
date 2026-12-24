import json
from datetime import timedelta
from unittest.mock import MagicMock

import pytest
from reportimporter.entity_cache import EntityCache
from reportimporter.models import EntityConfig

COUNTRY_FILTER = {
    "mode": "and",
    "filterGroups": [],
    "filters": [{"key": "entity_type", "values": ["Country"]}],
}


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _config(name, stix_class, filter_json="null"):
    return EntityConfig(
        name=name,
        stix_class=stix_class,
        filter=filter_json,
        fields="name\naliases",
        custom_attributes="name\naliases\nstandard_id",
    )


def _item(standard_id, name, updated_at, aliases=()):
    return {
        "standard_id": standard_id,
        "name": name,
        "aliases": list(aliases),
        "updated_at": updated_at,
    }


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.api.malware.list.return_value = [
        _item("malware--1", "Emotet", "2026-12-01T10:00:00.000Z", ["Geodo"])
    ]
    helper.api.location.list.return_value = [
        _item("location--1", "France", "2026-12-02T10:00:00.000Z")
    ]
    return helper


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def cache(helper, clock):
    configs = [
        _config("malware", "malware"),
        _config("location", "location", json.dumps(COUNTRY_FILTER)),
    ]
    return EntityCache(helper, configs, ttl=timedelta(hours=1), clock=clock)


def _names(entities):
    return sorted(value for entity in entities for value, _ in entity.patterns)


def test_first_call_lists_every_entity(cache, helper):
    entities, matcher = cache.get()

    assert _names(entities) == ["Emotet", "France", "Geodo"]
    assert sorted(matcher.find("Geodo and France")) == [0, 1]
    helper.api.location.list.assert_called_once_with(
        getAll=True,
        filters=COUNTRY_FILTER,
        customAttributes="name\naliases\nstandard_id\nupdated_at",
    )


def test_next_call_only_fetches_entities_updated_since(cache, helper, clock):
    cache.get()
    helper.api.malware.list.reset_mock()
    helper.api.location.list.reset_mock()
    helper.api.malware.list.return_value = []
    helper.api.location.list.return_value = []
    clock.now += 60

    cache.get()

    # One minute before the newest update seen, on top of the config filter.
    helper.api.location.list.assert_called_once_with(
        getAll=True,
        filters={
            "mode": "and",
            "filters": [
                {
                    "key": "updated_at",
                    "values": ["2026-12-02T09:59:00+00:00"],
                    "operator": "gt",
                }
            ],
            "filterGroups": [COUNTRY_FILTER],
        },
        customAttributes="name\naliases\nstandard_id\nupdated_at",
    )
    assert helper.api.malware.list.call_args.kwargs["filters"]["filterGroups"] == []


def test_unchanged_entities_keep_the_same_matcher(cache, helper, clock):
    first = cache.get()
    # The lookback lists the newest entities again, unchanged.
    helper.api.malware.list.return_value = [
        _item("malware--1", "Emotet", "2026-12-01T10:00:00.000Z", ["Geodo"])
    ]
    helper.api.location.list.return_value = [
        _item("location--1", "France", "2026-12-02T10:00:00.000Z")
    ]
    clock.now += 60

    assert cache.get() is first


def test_updated_and_new_entities_replace_the_cached_ones(cache, helper):
    cache.get()
    helper.api.malware.list.return_value = [
        _item("malware--1", "Emotet", "2026-12-03T10:00:00.000Z", ["Heodo"]),
        _item("malware--2", "Qakbot", "2026-12-03T11:00:00.000Z"),
    ]
    helper.api.location.list.return_value = []

    entities, matcher = cache.get()

    assert _names(entities) == ["Emotet", "France", "Heodo", "Qakbot"]
    assert matcher.find("Geodo") == {}


def test_lists_every_entity_again_once_the_ttl_expired(cache, helper, clock):
    cache.get()
    helper.api.malware.list.return_value = [
        _item("malware--2", "Qakbot", "2026-12-03T11:00:00.000Z")
    ]
    clock.now += 3600

    entities, _ = cache.get()

    # Emotet is gone: it was not listed this time.
    assert _names(entities) == ["France", "Qakbot"]
    assert helper.api.malware.list.call_args.kwargs["filters"] is None


def test_zero_ttl_lists_every_entity_for_every_file(helper, clock):
    cache = EntityCache(
        helper, [_config("malware", "malware")], ttl=timedelta(0), clock=clock
    )

    cache.get()
    cache.get()

    assert helper.api.malware.list.call_count == 2
    assert all(
        call.kwargs["filters"] is None
        for call in helper.api.malware.list.call_args_list
    )


def test_invalidated_entity_is_no_longer_matched(cache, helper):
    cache.get()
    helper.api.malware.list.return_value = []
    helper.api.location.list.return_value = []

    cache.invalidate("malware--1")
    entities, matcher = cache.get()

    assert _names(entities) == ["France"]
    assert matcher.find("Emotet") == {}


def test_entity_whose_names_are_now_all_excluded_is_dropped(helper, clock):
    config = EntityConfig(
        name="tool",
        stix_class="tool",
        fields="name\naliases",
        exclude_values="at",
        custom_attributes="name\naliases\nstandard_id",
    )
    helper.api.tool.list.return_value = [
        _item("tool--1", "Atool", "2026-12-01T10:00:00.000Z")
    ]
    cache = EntityCache(helper, [config], ttl=timedelta(hours=1), clock=clock)
    cache.get()
    helper.api.tool.list.return_value = [
        _item("tool--1", "at", "2026-12-02T10:00:00.000Z")
    ]

    entities, _ = cache.get()

    assert entities == []


def test_entity_without_standard_id_is_skipped(helper, clock):
    helper.api.malware.list.return_value = [
        _item(None, "Qakbot", "2026-12-03T10:00:00.000Z"),
        _item("malware--1", "Emotet", "2026-12-01T10:00:00.000Z"),
    ]
    cache = EntityCache(
        helper, [_config("malware", "malware")], ttl=timedelta(hours=1), clock=clock
    )
    clock.now += 60

    entities, _ = cache.get()
    cache.get()

    assert _names(entities) == ["Emotet"]
    helper.connector_logger.warning.assert_called()
    # Its date is not used either: updates start from the newest entity kept.
    update_filter = helper.api.malware.list.call_args.kwargs["filters"]
    assert update_filter["filters"][0]["values"] == ["2026-12-01T09:59:00+00:00"]


def test_without_a_readable_update_date_lists_every_entity_again(helper, clock):
    helper.api.malware.list.return_value = [
        _item("malware--1", "Emotet", "not a date"),
        _item("malware--2", "Qakbot", None),
    ]
    cache = EntityCache(
        helper, [_config("malware", "malware")], ttl=timedelta(hours=1), clock=clock
    )

    entities, _ = cache.get()
    cache.get()

    # No date to fetch the updates from: the second call lists everything.
    assert _names(entities) == ["Emotet", "Qakbot"]
    assert helper.api.malware.list.call_count == 2
    assert all(
        call.kwargs["filters"] is None
        for call in helper.api.malware.list.call_args_list
    )


def test_update_date_without_time_zone_is_read_as_utc(helper, clock):
    helper.api.malware.list.return_value = [
        _item("malware--1", "Emotet", "2026-12-01T10:00:00")
    ]
    cache = EntityCache(
        helper, [_config("malware", "malware")], ttl=timedelta(hours=1), clock=clock
    )
    cache.get()

    cache.get()

    assert helper.api.malware.list.call_args.kwargs["filters"]["filters"][0][
        "values"
    ] == ["2026-12-01T09:59:00+00:00"]


def test_failed_update_keeps_the_date_to_fetch_updates_from(cache, helper):
    cache.get()
    # Malware is fetched first and has a newer update, then location fails.
    helper.api.malware.list.return_value = [
        _item("malware--2", "Qakbot", "2026-12-05T10:00:00.000Z")
    ]
    helper.api.location.list.side_effect = ConnectionError("platform unreachable")

    with pytest.raises(ConnectionError):
        cache.get()

    helper.api.location.list.side_effect = None
    helper.api.location.list.return_value = []
    entities, _ = cache.get()

    # The retry still starts from the newest update before the failure.
    since = helper.api.location.list.call_args.kwargs["filters"]["filters"][0]
    assert since["values"] == ["2026-12-02T09:59:00+00:00"]
    assert _names(entities) == ["Emotet", "France", "Geodo", "Qakbot"]


def test_failed_full_load_keeps_the_cached_entities(cache, helper, clock):
    cache.get()
    clock.now += 3600
    helper.api.location.list.side_effect = ConnectionError("platform unreachable")

    with pytest.raises(ConnectionError):
        cache.get()

    helper.api.location.list.side_effect = None
    helper.api.malware.list.reset_mock()
    cache.get()

    # The TTL is still expired: everything is listed again.
    assert helper.api.malware.list.call_args.kwargs["filters"] is None


def test_unsupported_stix_class_is_reported(helper, clock):
    helper.api = object()
    cache = EntityCache(
        helper, [_config("malware", "malware")], ttl=timedelta(hours=1), clock=clock
    )

    with pytest.raises(NotImplementedError):
        cache.get()
