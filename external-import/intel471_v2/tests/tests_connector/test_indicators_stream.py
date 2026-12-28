from queue import Queue
from types import SimpleNamespace
from unittest.mock import MagicMock

from intel471.streams.verity471.indicators import Verity471IndicatorsStream

INITIAL_HISTORY_MILLIS = 1696156471000  # 2023-10-01


class _DummyEmptyBundle(Exception):
    """Stand-in for the backend's EmptyBundle."""


def _page(cursor_next, empty_bundle=False):
    to_stix = MagicMock(
        side_effect=_DummyEmptyBundle() if empty_bundle else None,
        return_value=SimpleNamespace(objects=[object()]),
    )
    return SimpleNamespace(
        indicators=[SimpleNamespace(id="malware-indicator--1")],
        cursor_next=cursor_next,
        to_stix=to_stix,
    )


def _build_indicators_stream(state, pages):
    """
    An indicators stream on a fully mocked Verity471 client returning `pages` and then
    an empty page. State is served from `state`. Returns the stream and the mock used
    in place of `STIXMapperSettings`.
    """
    client_wrapper = MagicMock()
    client_wrapper.backend_name = "verity471"
    client_wrapper.empty_bundle_exception = _DummyEmptyBundle
    client_wrapper.auth_exceptions = (_DummyEmptyBundle,)  # never matches here
    settings_class = MagicMock(name="STIXMapperSettings")
    client_wrapper.stix_mapper_settings_class = settings_class
    api_instance = client_wrapper.module.IndicatorsApi.return_value
    api_instance.get_indicators_stream.side_effect = [
        *pages,
        SimpleNamespace(indicators=[], cursor_next=pages[-1].cursor_next),
    ]
    stream = Verity471IndicatorsStream(
        client_wrapper,
        MagicMock(),  # helper
        Queue(),
        Queue(),
        initial_history=INITIAL_HISTORY_MILLIS,
    )
    stream._get_state = lambda key: state.get(key)
    stream._set_state = lambda key, value: state.__setitem__(key, value)
    return stream, settings_class


def test_first_run_skips_expired_indicators_on_every_page():
    """
    Without a stored cursor the run is the initial import: every page skips expired
    indicators, including those fetched after the first page has saved a cursor.
    """
    state = {}
    stream, settings_class = _build_indicators_stream(state, [_page("c1"), _page("c2")])

    bundles = list(stream.get_bundles())

    assert len(bundles) == 2
    assert [
        c.kwargs["skip_expired_indicators"] for c in settings_class.call_args_list
    ] == [True, True]
    assert state["indicators_cursor_v471"] == "c2"


def test_later_runs_keep_expired_indicators():
    """With a stored cursor everything is sent, so revocations still get through."""
    state = {"indicators_cursor_v471": "c0"}
    stream, settings_class = _build_indicators_stream(state, [_page("c1")])

    list(stream.get_bundles())

    assert settings_class.call_args.kwargs["skip_expired_indicators"] is False


def test_page_with_only_expired_indicators_moves_the_cursor_on():
    """A page the mapper empties yields nothing, but paging and the cursor go on."""
    state = {}
    stream, _ = _build_indicators_stream(
        state, [_page("c1", empty_bundle=True), _page("c2")]
    )

    bundles = list(stream.get_bundles())

    assert len(bundles) == 1
    assert state["indicators_cursor_v471"] == "c2"
