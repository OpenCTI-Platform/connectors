"""Unit tests for ``teamt5_connector.connector.TeamT5Connector``.

Pins the cursor-advance / log-branch contract on
``TeamT5Connector.process_message``:

* a run whose listings all complete advances the persisted
  ``last_run`` state;
* a failed listing holds ``last_run`` at the previous value so the
  next scheduled run retries the unprocessed window;
* a bundle that fails does not hold ``last_run``: it is saved in the
  state and retried on the next runs, up to
  ``teamt5.bundle_max_retries`` failed attempts;
* a failed listing logs an explicit warning rather than the misleading
  "No new ... found" info line, and the next handler still runs — pins
  the Copilot review thread on ``connector.py:122``.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest
from connectors_sdk import (
    Criticity,
    OctiUnreachableError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
)
from teamt5_connector.connector import TeamT5Connector


def _make_connector(listing_fails=False, retrieved_refs=None):
    """Build a connector with stub handlers we can drive deterministically.

    The connector's ``__init__`` instantiates ``Teamt5Client`` (which
    would try to authenticate against the upstream API) and the two
    real handlers. We side-step both by constructing the connector
    via ``__new__`` and assigning the attributes ``process_message``
    actually reads.
    """
    helper = Mock()
    helper.connector_logger = Mock()
    helper.connect_id = "connector-id"
    helper.connect_name = "TeamT5"
    helper.get_state.return_value = {"last_run": "2026-05-22T10:00:00"}

    work = Mock()
    work.initiate_work.return_value = "work--abc"
    helper.api.work = work

    connector = TeamT5Connector.__new__(TeamT5Connector)
    connector.helper = helper
    connector.config = SimpleNamespace(
        connector=SimpleNamespace(name="TeamT5", duration_period=3600),
        teamt5=SimpleNamespace(first_run_retrieval_timestamp=0, bundle_max_retries=3),
    )

    report_handler = MagicMock()
    report_handler.name = "Report"
    report_handler.partial_push = False
    report_handler.failed_refs = []
    report_handler.retrieve_bundle_references.return_value = retrieved_refs or []
    if listing_fails:
        # The client raises when a request still fails after its retries
        report_handler.retrieve_bundle_references.side_effect = ProviderApiServerError(
            "Report listing failed"
        )
    report_handler.push_objects.return_value = 0

    indicator_handler = MagicMock()
    indicator_handler.name = "Indicator Bundle"
    indicator_handler.partial_push = False
    indicator_handler.failed_refs = []
    indicator_handler.retrieve_bundle_references.return_value = []
    indicator_handler.push_objects.return_value = 0

    connector.report_handler = report_handler
    connector.indicator_bundle_handler = indicator_handler
    return connector, helper, report_handler, indicator_handler


class TestProcessMessageNoNewItemsLogBranching:
    """The empty-listing log differs from the failed-listing log.

    Pins the Copilot review thread on ``connector.py:122``: the
    previous shape always logged "No new <handler>s found" when the
    listing returned no refs, even when the listing actually FAILED
    after a failed page. That was misleading — the run did not "find
    no new items", it failed to retrieve them — and it hid the
    actionable retry-on-next-cycle behaviour from the operator. A
    failed listing now logs a dedicated warning and the run goes on
    with the next handler.
    """

    def test_logs_no_new_items_when_listing_truly_empty(self):
        # ``report_handler`` is unpacked from ``_make_connector`` but
        # not read by this test (it asserts against the helper's log
        # calls instead). Discard the slot with ``_`` to keep flake8
        # F841 happy.
        connector, helper, _, _ = _make_connector(retrieved_refs=[])

        with patch("teamt5_connector.connector.datetime") as fake_datetime:
            fake_datetime.now.return_value = SimpleNamespace(
                isoformat=lambda timespec=None: "2026-05-22T11:00:00"
            )
            fake_datetime.fromisoformat = lambda s: SimpleNamespace(
                timestamp=lambda: 1700000000.0
            )
            fake_datetime.fromtimestamp = lambda ts: f"<{ts}>"
            connector.process_message()

        # Mixture of info / warning calls — assert the "No new" info
        # message fired AND no retrieval-aborted warning fired for the
        # report handler.
        info_messages = [
            args[0] if args else kwargs.get("msg")
            for args, kwargs in (
                (call.args, call.kwargs)
                for call in helper.connector_logger.info.call_args_list
            )
        ]
        assert any(
            "No new Reports found" in (msg or "") for msg in info_messages
        ), f"expected 'No new Reports found' info log; got: {info_messages}"
        warning_messages = [
            args[0] if args else kwargs.get("msg")
            for args, kwargs in (
                (call.args, call.kwargs)
                for call in helper.connector_logger.warning.call_args_list
            )
        ]
        assert not any(
            "Error while retrieving the listing" in (msg or "")
            for msg in warning_messages
        ), f"unexpected listing warning on clean run: {warning_messages}"

    def test_logs_a_warning_when_a_listing_fails(self):
        # Same ``_`` discard as the sibling clean-run test above.
        connector, helper, _, _ = _make_connector(listing_fails=True, retrieved_refs=[])

        with patch("teamt5_connector.connector.datetime") as fake_datetime:
            fake_datetime.now.return_value = SimpleNamespace(
                isoformat=lambda timespec=None: "2026-05-22T11:00:00"
            )
            fake_datetime.fromisoformat = lambda s: SimpleNamespace(
                timestamp=lambda: 1700000000.0
            )
            fake_datetime.fromtimestamp = lambda ts: f"<{ts}>"
            connector.process_message()

        # The dedicated warning fired and the misleading "No
        # new ... found" did NOT.
        warning_messages = [
            args[0] if args else kwargs.get("msg")
            for args, kwargs in (
                (call.args, call.kwargs)
                for call in helper.connector_logger.warning.call_args_list
            )
        ]
        assert (
            "Error while retrieving the listing, going on with what was retrieved"
            in warning_messages
        ), f"expected listing warning; got: {warning_messages}"

        info_messages = [
            args[0] if args else kwargs.get("msg")
            for args, kwargs in (
                (call.args, call.kwargs)
                for call in helper.connector_logger.info.call_args_list
            )
        ]
        assert not any(
            "No new Reports found" in (msg or "") for msg in info_messages
        ), (
            "must NOT log 'No new Reports found' when the listing failed; "
            f"got: {info_messages}"
        )


class TestProcessMessageCursorAdvance:
    """The persisted ``last_run`` cursor only advances when every listing completes.

    A handler whose listing failed must leave ``last_run`` at the previous
    value so the next scheduled cycle retries the unprocessed window.
    Otherwise the connector silently skips every TeamT5 item of the pages
    that were not retrieved.
    """

    def test_failed_listing_holds_cursor(self):
        connector, helper, _, _ = _make_connector(listing_fails=True, retrieved_refs=[])

        with patch("teamt5_connector.connector.datetime") as fake_datetime:
            fake_datetime.now.return_value = SimpleNamespace(
                isoformat=lambda timespec=None: "2026-05-22T11:00:00"
            )
            fake_datetime.fromisoformat = lambda s: SimpleNamespace(
                timestamp=lambda: 1700000000.0
            )
            fake_datetime.fromtimestamp = lambda ts: f"<{ts}>"
            connector.process_message()

        # ``set_state`` is what advances the cursor; a run with a failed
        # listing must skip that call entirely so the previous ``last_run``
        # value persists.
        helper.set_state.assert_not_called()

    def test_references_retrieved_before_a_failed_page_are_pushed(
        self, run_through_pycti
    ):
        connector, helper, report_handler, _ = _make_connector()

        def references_then_failure(last_run_timestamp):
            yield {"id": "1"}
            # Raised during the run, like the client does once its retries are exhausted
            raise ProviderApiServerError("Report listing failed")

        report_handler.retrieve_bundle_references.side_effect = references_then_failure

        errors = _run(connector, run_through_pycti)

        # The reference of the page that was retrieved goes to OpenCTI...
        report_handler.push_objects.assert_called_once_with("work--abc", [{"id": "1"}])
        # ...the listing error is reported...
        assert [error["code"] for error in errors] == ["api.server"]
        # ...and the cursor is held, as the listing did not complete
        helper.set_state.assert_not_called()

    def test_failed_listing_does_not_stop_the_next_handler(self):
        connector, helper, _, indicator_handler = _make_connector(listing_fails=True)

        with patch("teamt5_connector.connector.datetime") as fake_datetime:
            fake_datetime.now.return_value = SimpleNamespace(
                isoformat=lambda timespec=None: "2026-05-22T11:00:00"
            )
            fake_datetime.fromisoformat = lambda s: SimpleNamespace(
                timestamp=lambda: 1700000000.0
            )
            fake_datetime.fromtimestamp = lambda ts: f"<{ts}>"
            connector.process_message()

        indicator_handler.retrieve_bundle_references.assert_called_once()
        helper.connector_logger.warning.assert_any_call(
            "Error while retrieving the listing, going on with what was retrieved",
            meta={"handler": "Report", "error": "Report listing failed"},
        )

    def test_clean_run_advances_cursor(self):
        connector, helper, _, _ = _make_connector(retrieved_refs=[])

        with patch("teamt5_connector.connector.datetime") as fake_datetime:
            fake_datetime.now.return_value = SimpleNamespace(
                isoformat=lambda timespec=None: "2026-05-22T11:00:00"
            )
            fake_datetime.fromisoformat = lambda s: SimpleNamespace(
                timestamp=lambda: 1700000000.0
            )
            fake_datetime.fromtimestamp = lambda ts: f"<{ts}>"
            connector.process_message()

        helper.set_state.assert_called_once()
        new_state = helper.set_state.call_args.args[0]
        assert new_state["last_run"] == "2026-05-22T11:00:00"


def _call(connector):
    """Call ``process_message`` with the same frozen clock as the tests above."""
    with patch("teamt5_connector.connector.datetime") as fake_datetime:
        fake_datetime.now.return_value = SimpleNamespace(
            isoformat=lambda timespec=None: "2026-05-22T11:00:00"
        )
        fake_datetime.fromisoformat = lambda s: SimpleNamespace(
            timestamp=lambda: 1700000000.0
        )
        fake_datetime.fromtimestamp = lambda ts: f"<{ts}>"
        return connector.process_message()


def _run(connector, run_through_pycti):
    """Run ``process_message`` once as pycti does, with the frozen clock above.

    Returns the errors that pycti reports to OpenCTI for the run.
    """
    return run_through_pycti(lambda: _call(connector))


LAST_RUN = "2026-05-22T10:00:00"
NEW_LAST_RUN = "2026-05-22T11:00:00"


def _ref(alias):
    return {"alias": alias, "created_at": 0, "stix_url": f"https://t5.invalid/{alias}"}


def _entry(alias, attempts, **fields):
    return {"attempts": attempts, "ref": _ref(alias), **fields}


class TestFailedBundles:
    """A bundle that fails is saved in the state and retried, up to
    ``bundle_max_retries`` failed attempts (3 here), without holding ``last_run``."""

    @staticmethod
    def _connector(listed=(), failing=(), saved=None, **kwargs):
        """A connector whose report handler lists the ``listed`` aliases, fails to push
        the ``failing`` ones, and whose state holds the ``saved`` failed bundles."""
        connector, helper, report_handler, indicator_handler = _make_connector(
            retrieved_refs=[_ref(alias) for alias in listed], **kwargs
        )

        def push_objects(work_id, bundle_refs):
            report_handler.failed_refs = [
                ref for ref in bundle_refs if ref["alias"] in failing
            ]
            report_handler.partial_push = bool(report_handler.failed_refs)
            return len(bundle_refs) - len(report_handler.failed_refs)

        report_handler.push_objects.side_effect = push_objects
        state = {"last_run": LAST_RUN}
        if saved:
            state["failed_bundles"] = {"Report": saved}
        helper.get_state.return_value = state
        return connector, helper, report_handler, indicator_handler

    def test_failed_bundle_is_saved_and_the_cursor_advances(self):
        connector, helper, _, _ = self._connector(listed=["a", "b"], failing=["b"])

        _call(connector)

        helper.set_state.assert_called_once_with(
            {"last_run": NEW_LAST_RUN, "failed_bundles": {"Report": [_entry("b", 1)]}}
        )
        # The failure stays visible: the work is closed in error
        helper.api.work.to_processed.assert_called_once_with(
            "work--abc", "Connector Pushed 1 Reports", in_error=True
        )

    def test_first_run_with_a_failed_bundle_saves_last_run(self):
        connector, helper, _, _ = self._connector(listed=["a"], failing=["a"])
        helper.get_state.return_value = None

        _call(connector)

        helper.set_state.assert_called_once_with(
            {"last_run": NEW_LAST_RUN, "failed_bundles": {"Report": [_entry("a", 1)]}}
        )

    def test_saved_bundle_is_retried_and_leaves_the_state_once_pushed(self):
        connector, helper, report_handler, _ = self._connector(
            listed=["new"], saved=[_entry("old", 1)]
        )

        _call(connector)

        report_handler.push_objects.assert_called_once_with(
            "work--abc", [_ref("new"), _ref("old")]
        )
        helper.set_state.assert_called_once_with({"last_run": NEW_LAST_RUN})

    def test_saved_bundle_is_retried_when_nothing_new_is_listed(self):
        connector, helper, report_handler, _ = self._connector(
            failing=["old"], saved=[_entry("old", 1)]
        )

        _call(connector)

        report_handler.push_objects.assert_called_once_with("work--abc", [_ref("old")])
        helper.set_state.assert_called_once_with(
            {"last_run": NEW_LAST_RUN, "failed_bundles": {"Report": [_entry("old", 2)]}}
        )

    def test_saved_bundle_listed_again_is_pushed_once(self):
        connector, _, report_handler, _ = self._connector(
            listed=["old"], saved=[_entry("old", 1)]
        )

        _call(connector)

        report_handler.push_objects.assert_called_once_with("work--abc", [_ref("old")])

    def test_bundle_is_given_up_after_the_last_attempt(self, run_through_pycti):
        connector, helper, _, _ = self._connector(
            failing=["old"], saved=[_entry("old", 2)]
        )

        errors = _run(connector, run_through_pycti)

        message = "Giving up on Report old after 3 failed attempts"
        assert [(error["code"], error["message"]) for error in errors] == [
            ("data.not_found", f"DataNotFoundError: {message}")
        ]
        helper.connector_logger.error.assert_called_once_with(
            "Giving up on a STIX bundle, it will not be retried",
            meta={"handler": "Report", "error": message},
        )
        helper.set_state.assert_called_once_with({"last_run": NEW_LAST_RUN})

    def test_failed_listing_does_not_use_up_the_attempts(self):
        connector, helper, report_handler, _ = self._connector(
            failing=["old"], saved=[_entry("old", 2)], listing_fails=True
        )

        _call(connector)

        # Neither the saved bundle nor the cursor changes: nothing to save
        report_handler.push_objects.assert_not_called()
        helper.set_state.assert_not_called()

    def test_failed_listing_saves_the_failed_bundles_but_holds_the_cursor(self):
        connector, helper, _, indicator_handler = self._connector(
            listed=["a"], failing=["a"]
        )
        indicator_handler.retrieve_bundle_references.side_effect = (
            ProviderApiServerError("Indicator Bundle listing failed")
        )

        _call(connector)

        helper.set_state.assert_called_once_with(
            {"last_run": LAST_RUN, "failed_bundles": {"Report": [_entry("a", 1)]}}
        )

    def test_saved_bundle_of_a_partial_listing_is_not_attempted(
        self, run_through_pycti
    ):
        """The page listing the saved bundle again is retrieved, the next one fails."""
        connector, helper, report_handler, _ = self._connector(
            failing=["old"], saved=[_entry("old", 2)]
        )

        def references_then_failure(last_run_timestamp):
            yield _ref("old")
            yield _ref("new")
            raise ProviderApiServerError("Report listing failed")

        report_handler.retrieve_bundle_references.side_effect = references_then_failure

        _run(connector, run_through_pycti)

        report_handler.push_objects.assert_called_once_with("work--abc", [_ref("new")])
        # The saved bundle keeps its number of attempts: nothing to save
        helper.set_state.assert_not_called()

    @pytest.mark.parametrize(
        "failing, saved_after", [([], None), (["old"], [_entry("old", 2)])]
    )
    def test_saved_bundle_listed_again_without_url_is_retried_with_the_saved_one(
        self, failing, saved_after
    ):
        connector, helper, report_handler, _ = self._connector(
            failing=failing, saved=[_entry("old", 1)]
        )
        report_handler.retrieve_bundle_references.return_value = [
            {**_ref("old"), "stix_url": None}
        ]

        _call(connector)

        report_handler.push_objects.assert_called_once_with("work--abc", [_ref("old")])
        new_state = helper.set_state.call_args.args[0]
        assert new_state.get("failed_bundles", {}).get("Report") == saved_after

    def test_saved_bundle_listed_again_is_retried_with_the_listed_reference(self):
        """The listed URL is the most recent one: the saved one may have expired."""
        connector, _, report_handler, _ = self._connector(saved=[_entry("old", 1)])
        listed_ref = {**_ref("old"), "stix_url": "https://t5.invalid/old?signature=2"}
        report_handler.retrieve_bundle_references.return_value = [listed_ref]

        _call(connector)

        report_handler.push_objects.assert_called_once_with("work--abc", [listed_ref])

    def test_given_up_bundle_is_not_attempted_again_while_the_cursor_is_held(
        self, run_through_pycti
    ):
        """The other listing keeps failing, so the report is listed at every run."""
        connector, helper, report_handler, indicator_handler = self._connector(
            listed=["bad"], failing=["bad"]
        )
        state = {"last_run": LAST_RUN}
        helper.get_state.side_effect = lambda: dict(state)
        helper.set_state.side_effect = state.update

        def failed_listing(last_run_timestamp):
            raise ProviderApiServerError("Indicator Bundle listing failed")

        indicator_handler.retrieve_bundle_references.side_effect = failed_listing

        errors = [_run(connector, run_through_pycti) for _ in range(5)]

        # 3 attempts, and the bundle is reported as given up only once
        assert report_handler.push_objects.call_count == 3
        assert [[error["code"] for error in run] for run in errors] == [
            ["api.server"],
            ["api.server"],
            ["data.not_found", "api.server"],
            ["api.server"],
            ["api.server"],
        ]
        assert state == {
            "last_run": LAST_RUN,
            "failed_bundles": {"Report": [_entry("bad", 3, given_up=True)]},
        }

    def test_given_up_bundle_leaves_the_state_once_the_cursor_advances(self):
        connector, helper, report_handler, _ = self._connector(
            listed=["bad"], saved=[_entry("bad", 3, given_up=True)]
        )

        _call(connector)

        # Still listed in this run, but not in the next ones: they start after it
        report_handler.push_objects.assert_not_called()
        helper.set_state.assert_called_once_with({"last_run": NEW_LAST_RUN})


class TestCloseWorkInError:
    def test_no_open_work_is_a_noop(self, empty_error_store):
        connector, helper, _, _ = _make_connector()

        connector._close_work_in_error(None, RuntimeError("boom"))

        helper.api.work.to_processed.assert_not_called()
        assert empty_error_store.get_errors() == []

    def test_open_work_is_closed_in_error(self, empty_error_store):
        connector, helper, _, _ = _make_connector()

        connector._close_work_in_error("work--abc", RuntimeError("boom"))

        helper.api.work.to_processed.assert_called_once_with(
            "work--abc", "Unhandled exception: boom", in_error=True
        )
        assert empty_error_store.get_errors() == []

    def test_failure_to_close_raises_octi_unreachable(self, empty_error_store):
        connector, helper, _, _ = _make_connector()
        cause = ConnectionError("platform down")
        helper.api.work.to_processed.side_effect = cause

        with pytest.raises(OctiUnreachableError) as raised:
            connector._close_work_in_error("work--abc", RuntimeError("boom"))

        assert "work--abc" in str(raised.value)
        assert "platform down" in str(raised.value)
        assert raised.value.__cause__ is cause
        assert empty_error_store.get_errors() == [raised.value]
        # The method only raises: it logs nothing
        assert helper.connector_logger.method_calls == []


class TestProcessMessageReturnsErrors:
    """``process_message`` returns the errors of the run to pycti."""

    def test_clean_run_returns_empty_list(self, run_through_pycti):
        connector, _, _, _ = _make_connector()

        assert _run(connector, run_through_pycti) == []

    def test_errors_recorded_during_the_run_are_returned(self, run_through_pycti):
        connector, helper, report_handler, _ = _make_connector()

        def failed_listing(last_run_timestamp):
            ProviderApiRateLimitError("throttled")
            return []

        report_handler.retrieve_bundle_references.side_effect = failed_listing

        errors = _run(connector, run_through_pycti)

        assert [error["code"] for error in errors] == ["api.rate_limit"]
        # The flow is unchanged: a clean listing still advances the cursor
        helper.set_state.assert_called_once()

    def test_standard_error_stopping_the_run_is_returned_last(self, run_through_pycti):
        connector, helper, report_handler, _ = _make_connector()

        def failed_run(last_run_timestamp):
            ProviderApiServerError("page 1")
            raise OctiUnreachableError("platform down")

        report_handler.retrieve_bundle_references.side_effect = failed_run

        errors = _run(connector, run_through_pycti)

        assert errors == [
            {
                "code": "api.server",
                "message": "ProviderApiServerError: page 1",
                "criticity": int(Criticity.ERROR),
            },
            {
                "code": "octi.unreachable",
                "message": "OctiUnreachableError: platform down",
                "criticity": int(Criticity.ERROR),
            },
        ]
        helper.set_state.assert_not_called()
        helper.connector_logger.error.assert_called_once()

    def test_unexpected_exception_is_returned_as_unknown(self, run_through_pycti):
        connector, helper, report_handler, _ = _make_connector()
        report_handler.retrieve_bundle_references.side_effect = RuntimeError("boom")

        errors = _run(connector, run_through_pycti)

        assert errors == [
            {
                "code": "other.unknown",
                "message": "RuntimeError: boom",
                "criticity": int(Criticity.CRITICAL),
            }
        ]
        helper.set_state.assert_not_called()

    def test_unknown_error_names_the_exception_type(self, run_through_pycti):
        """``str(KeyError('objects'))`` alone would only say ``'objects'``."""
        connector, _, report_handler, _ = _make_connector()
        cause = KeyError("objects")
        report_handler.retrieve_bundle_references.side_effect = cause

        errors = _run(connector, run_through_pycti)

        assert errors[0]["message"] == "KeyError: 'objects'"

    def test_errors_of_the_previous_run_are_not_returned_again(
        self, empty_error_store, run_through_pycti
    ):
        connector, _, _, _ = _make_connector()
        ProviderApiServerError("previous run")

        assert _run(connector, run_through_pycti) == []

    def test_failure_to_close_work_is_returned_before_the_run_error(
        self, run_through_pycti
    ):
        connector, helper, report_handler, _ = _make_connector(
            retrieved_refs=[{"stix_url": "https://example.com/bundle"}]
        )
        report_handler.push_objects.side_effect = RuntimeError("push failed")
        helper.api.work.to_processed.side_effect = ConnectionError("platform down")

        errors = _run(connector, run_through_pycti)

        assert [error["code"] for error in errors] == [
            "octi.unreachable",
            "other.unknown",
        ]
        helper.api.work.to_processed.assert_called_once_with(
            "work--abc", "Unhandled exception: push failed", in_error=True
        )

    def test_stopping_the_connector_reports_nothing(self, run_through_pycti):
        connector, _, report_handler, _ = _make_connector()
        report_handler.retrieve_bundle_references.side_effect = KeyboardInterrupt

        with pytest.raises(SystemExit) as info:
            _call(connector)

        assert info.value.code == 0
