from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from conftest import load_fixture, make_settings
from connector import ConnectorState, CybleVisionIocsConnector, IocsProcessor
from connectors_sdk import (
    ApiClientError,
    ExternalImportConnector,
    ProviderApiServerError,
)
from connectors_sdk.client.exceptions import ApiUnauthorizedError
from connectors_sdk.exceptions.error_store import ErrorStore

NOW = datetime(2026, 12, 16, 12, tzinfo=timezone.utc)


def _processor(state=None, **overrides):
    # Tests never reach the profile API: a test that needs profiles turns
    # lookups on and replaces the client's methods.
    overrides.setdefault("fetch_profiles", False)
    processor = IocsProcessor()
    processor.inject_dependencies(
        settings=make_settings({"cyble_vision_iocs": overrides}),
        helper=MagicMock(),
        state=state or ConnectorState(),
    )
    processor.post_init()
    return processor


def _iocs(fixture):
    return load_fixture(fixture)["data"]["iocs"]


def test_first_run_slices_cover_the_lookback():
    processor = _processor(import_since="P1D", window_size="PT6H")
    start = processor.settings.cyble_vision_iocs.import_since
    now = start + timedelta(days=1)
    slices = processor.slices(now)
    assert len(slices) == 4
    assert slices[0][0] == start
    assert slices[-1][1] == now
    assert all(b - a == timedelta(hours=6) for a, b in slices)


def test_later_runs_start_at_the_checkpoint():
    state = ConnectorState()
    state.last_seen_until = (NOW - timedelta(minutes=90)).isoformat()
    processor = _processor(state=state)
    slices = processor.slices(NOW)
    assert [(b - a) for a, b in slices] == [timedelta(hours=1), timedelta(minutes=30)]
    assert slices[0][0] == NOW - timedelta(minutes=90)


def test_filters_reach_the_client():
    processor = _processor(ioc_types="Domain,IPv4", regions="Europe & UK")
    assert processor.filters.to_body()["iocType"] == "Domain,IPv4"
    assert processor.filters.to_body()["regions"] == "Europe & UK"


def _state(minutes_ago):
    state = ConnectorState()
    state.last_seen_until = (
        datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    ).isoformat()
    return state


def _page(slice_no, page_no):
    """Two distinct domain IOCs for one page of one slice."""
    template = _iocs("iocs_page_sample.json")[0]
    return [
        {**template, "ioc": f"s{slice_no}-p{page_no}-{i}.example"} for i in range(2)
    ]


def _run(processor, pages_per_slice=2, fail_on_slice=None, pages=None, error=None):
    """Run collect+transform with a fake client.

    Returns the bundles sent and the checkpoint seen while each was sent.
    """
    calls = {"n": 0}

    def fake_iter(filters, since, until):
        calls["n"] += 1
        if calls["n"] == fail_on_slice:
            raise error or ApiClientError("boom")
        if pages is not None:
            yield from pages
            return
        for page_no in range(pages_per_slice):
            yield _page(calls["n"], page_no)

    processor.client.iter_iocs = fake_iter
    bundles, checkpoints = [], []
    for bundle in processor.transform(processor.collect()):
        bundles.append(bundle)
        checkpoints.append(processor.state.last_seen_until)
    return bundles, checkpoints


def _indicators(bundles):
    return [
        o
        for bundle in bundles
        for o in bundle
        if getattr(o, "type", None) == "indicator"
    ]


def test_checkpoint_moves_only_after_a_slice_is_complete():
    state = _state(90)
    start = state.last_seen_until
    processor = _processor(state=state)

    bundles, checkpoints = _run(processor)

    # Two slices (60 + 30 min) x two pages each.
    assert len(bundles) == 4
    assert len(_indicators(bundles)) == 8
    # While a slice's pages are being sent, the checkpoint has not passed it.
    assert checkpoints[0] == checkpoints[1] == start
    assert checkpoints[2] == checkpoints[3] > start
    assert processor.state.last_seen_until > checkpoints[3]


def test_api_error_keeps_the_checkpoint_at_the_last_complete_slice():
    start = datetime.now(timezone.utc) - timedelta(minutes=150)
    state = ConnectorState()
    state.last_seen_until = start.isoformat()
    processor = _processor(state=state)

    bundles, _ = _run(processor, fail_on_slice=2)

    assert len(bundles) == 2  # only slice 1 was sent
    done = datetime.fromisoformat(processor.state.last_seen_until)
    assert done == start + timedelta(hours=1)


def test_repeated_ioc_in_the_same_run_is_sent_once():
    processor = _processor(state=_state(90))
    page = _iocs("iocs_page_sample.json")

    bundles, _ = _run(processor, pages=[page])

    # Both slices return the same 2 IOCs; the second slice sends nothing.
    assert len(bundles) == 1
    assert len(_indicators(bundles)) == 2


def test_changed_ioc_in_a_later_slice_is_sent_again():
    processor = _processor(state=_state(90))
    ioc = _iocs("iocs_page_sample.json")[0]
    slices = iter([[ioc], [{**ioc, "risk_score": 80}]])

    def fake_iter(filters, since, until):
        yield next(slices)

    processor.client.iter_iocs = fake_iter
    bundles = list(processor.transform(processor.collect()))

    # The second slice has a new score: its Indicator is sent again.
    indicators = _indicators(bundles)
    assert len(indicators) == 2
    assert indicators[0].id == indicators[1].id
    assert indicators[0] != indicators[1]


def test_api_error_is_recorded_and_completed_slices_keep_their_checkpoint():
    state = _state(90)
    start = datetime.fromisoformat(state.last_seen_until)
    processor = _processor(state=state)
    error_store = ErrorStore()
    error_store.start_recording()
    try:
        _run(processor, fail_on_slice=2, error=ApiUnauthorizedError("401"))
    finally:
        errors = error_store.stop_recording()

    assert [e.code for e in errors] == ["api.authentication"]
    # The run returns normally, so the SDK saves the slice-1 checkpoint.
    done = datetime.fromisoformat(processor.state.last_seen_until)
    assert done == start + timedelta(hours=1)


def test_unsupported_and_broken_iocs_are_skipped():
    processor = _processor(state=_state(30))
    page = _iocs("iocs_page_all_types.json") + [{"ioc": "", "ioc_type": "Domain"}]

    bundles, _ = _run(processor, pages=[page])

    assert len(bundles) == 1
    assert bundles[0][0] is processor.author
    assert bundles[0][1] is processor.marking
    # 11 IOCs: one unsupported type, the empty one dropped too
    assert len(_indicators(bundles)) == 10


def _threat_page(n, malware="Example Stealer"):
    template = _iocs("iocs_page_all_types.json")
    actor_ioc = next(i for i in template if i["ioc"] == "actor-infra.example")
    return [
        {**actor_ioc, "ioc": f"p{n}-{i}.example", "related_malware": [malware]}
        for i in range(3)
    ]


def _of(bundle, class_name):
    return [o for o in bundle if type(o).__name__ == class_name]


def test_shared_threats_and_links_are_sent_once_per_run():
    processor = _processor(state=_state(30), fetch_profiles=False)
    bundles, _ = _run(processor, pages=[_threat_page(1), _threat_page(2)])

    assert len(bundles) == 2
    assert len(_indicators(bundles)) == 6
    first_rels = {o.id for o in _of(bundles[0], "Relationship")}
    second_rels = {o.id for o in _of(bundles[1], "Relationship")}
    # Page 2 only sends its own IOCs' links, none of page 1's again ...
    assert first_rels and second_rels and not first_rels & second_rels
    # ... and within page 1, each location and threat appears once.
    ids = [o.id for o in bundles[0]]
    assert len(ids) == len(set(ids))
    # The shared malware rides along with page 2's new "indicates" links.
    assert [m.name for m in _of(bundles[1], "Malware")] == ["Example Stealer"]


def test_profiles_are_fetched_once_per_name_per_run():
    processor = _processor(state=_state(30), fetch_profiles=True)
    calls = []

    def get_malware(key):
        calls.append(key)
        return load_fixture("profiles.json")["malware"]["data"]

    processor.profile_client.get_actor = lambda key: None
    processor.profile_client.get_malware = get_malware
    bundles, _ = _run(processor, pages=[_threat_page(1), _threat_page(2)])

    assert calls == ["examplestealer"]
    (malware,) = [m for m in _of(bundles[0], "Malware") if m.name == "Example Stealer"]
    assert malware.description == "Example Stealer is a synthetic test malware."


def test_profile_lookups_can_be_disabled():
    assert _processor(fetch_profiles=False).profile_client is None


def test_errors_recorded_during_a_run_are_reported(monkeypatch):
    def run(self):
        ProviderApiServerError("Cyble Vision IOC fetch failed")

    monkeypatch.setattr(ExternalImportConnector, "callback", run)
    connector = CybleVisionIocsConnector.__new__(CybleVisionIocsConnector)

    with pytest.raises(ExceptionGroup) as raised:
        connector.callback()
    assert [e.code for e in raised.value.exceptions] == ["api.server"]
