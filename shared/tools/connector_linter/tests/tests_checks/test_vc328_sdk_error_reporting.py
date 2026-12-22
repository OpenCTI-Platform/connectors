"""Unit tests for VC328 — external-import connectors must report errors with the SDK."""

import pytest
from connector_linter.models import Severity
from connector_linter.runner import run_checks

_DECORATED = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except Exception as err:
            self.logger.error("Run failed", meta={"error": str(err)})
            raise
"""

_WRAPPED = """\
from connectors_sdk import report_connector_errors


class Connector:
    def process_message(self) -> None:
        self.run()

    def run(self) -> None:
        self.helper.schedule_process(
            message_callback=report_connector_errors(self.process_message),
            duration_period=1,
        )
"""

_SUBCLASS = """\
from connectors_sdk import ExternalImportConnector, report_connector_errors


class RiskListsConnector(ExternalImportConnector):
    @report_connector_errors
    def callback(self) -> None:
        super().callback()
"""

_NOT_REPORTED = """\
class Connector:
    def process_message(self) -> None:
        self.run()
"""

_IMPORTED_NOT_USED = """\
from connectors_sdk import report_connector_errors


class Connector:
    def process_message(self) -> None:
        self.run()
"""

_SWALLOWED = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except Exception as err:
            self.logger.error("Run failed", meta={"error": str(err)})
"""

_BARE_EXCEPT_SWALLOWED = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except:
            pass
"""

_SPECIFIC_EXCEPT_OK = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except KeyError:
            pass
"""

_NESTED_SWALLOW_OK = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        for item in self.items():
            try:
                self.send(item)
            except Exception as err:
                self.logger.warning("Skipping item", meta={"error": str(err)})
"""

_ERROR_STORE = """\
from connectors_sdk import ErrorStore, report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        ErrorStore().start_recording()
"""

_ALIASED = """\
from connectors_sdk import report_connector_errors as rce


class Connector:
    @rce
    def process_message(self) -> None:
        pass
"""

_MODULE_ATTRIBUTE = """\
import connectors_sdk


class Connector:
    @connectors_sdk.report_connector_errors
    def process_message(self) -> None:
        pass
"""

_MODULE_ALIAS_CALL = """\
import connectors_sdk as sdk


class Connector:
    def run(self) -> None:
        self.helper.schedule_process(
            message_callback=sdk.report_connector_errors(self.process_message),
            duration_period=1,
        )
"""

_SUBMODULE_IMPORT = """\
from connectors_sdk.connectors.external_import import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        pass
"""

_WRAP_IN_MAIN = """\
from connectors_sdk import report_connector_errors

connector = Connector()
callback = report_connector_errors(connector.process_message)
"""

_CALLBACK_IN_OTHER_FILE = """\
class Connector:
    def process_message(self) -> None:
        try:
            self.run()
        except Exception:
            pass
"""

_NOT_THE_SDK_DECORATOR = """\
from my_lib import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        pass
"""

_TUPLE_EXCEPT_SWALLOWED = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except (KeyError, Exception):
            pass
"""

_TUPLE_SPECIFIC_OK = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except (KeyError, ValueError):
            pass
"""

_TRY_IN_WITH_SWALLOWED = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        with self.lock:
            try:
                self.run()
            except Exception:
                pass
"""

_TRY_IN_IF_SWALLOWED = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        if self.enabled:
            try:
                self.run()
            except Exception:
                pass
"""

_CONDITIONAL_RAISE_SWALLOWED = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except Exception as err:
            if self.strict:
                raise
"""

_RAISE_FROM_OK = """\
from connectors_sdk import UnknownError, report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            self.run()
        except Exception as err:
            raise UnknownError("Run failed") from err
"""

_TRY_IN_LOOP_OK = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        with self.lock:
            for item in self.items():
                try:
                    self.send(item)
                except Exception:
                    pass
"""

_TRY_IN_TRY_OK = """\
from connectors_sdk import report_connector_errors


class Connector:
    @report_connector_errors
    def process_message(self) -> None:
        try:
            try:
                self.close_work()
            except Exception:
                pass
            self.run()
        except Exception:
            raise
"""

_SCHEDULED_RERAISE = """\
class Connector:
    def process(self) -> None:
        try:
            self.run()
        except Exception as err:
            self.close_work(err)
            raise

    def start(self) -> None:
        self.helper.schedule_process(
            message_callback=self.process, duration_period=1
        )
"""

_SCHEDULED_NO_TRY = """\
class Connector:
    def process(self) -> None:
        self.run()

    def start(self) -> None:
        self.helper.schedule_iso(self.process, "PT1H")
"""

_SCHEDULED_SWALLOWED = """\
class Connector:
    def process(self) -> None:
        try:
            self.run()
        except Exception as err:
            self.logger.error("Run failed", meta={"error": str(err)})

    def start(self) -> None:
        self.helper.schedule_process(
            message_callback=self.process, duration_period=1
        )
"""

_SCHEDULED_OTHER_FILE = """\
class Connector:
    def start(self) -> None:
        self.helper.schedule_process(
            message_callback=self.process, duration_period=1
        )
"""


class TestVC328SdkErrorReporting:
    """VC328 checks that the run callback reports its errors with the SDK."""

    @pytest.mark.parametrize("source", [_DECORATED, _WRAPPED, _SUBCLASS])
    def test_passes_when_callback_is_wrapped(self, connector_src, source):
        path = connector_src(("src/main.py", source), connector_type="EXTERNAL_IMPORT")
        results = run_checks(path, select=["VC328"])
        assert [r.severity for r in results] == [Severity.INFO]

    def test_passes_nested_item_handler_that_skips(self, connector_src):
        """Only the top-level handler must re-raise, not the per-item ones."""
        path = connector_src(
            ("src/main.py", _NESTED_SWALLOW_OK), connector_type="EXTERNAL_IMPORT"
        )
        results = run_checks(path, select=["VC328"])
        assert [r.severity for r in results] == [Severity.INFO]

    def test_passes_specific_except_that_does_not_reraise(self, connector_src):
        path = connector_src(
            ("src/main.py", _SPECIFIC_EXCEPT_OK), connector_type="EXTERNAL_IMPORT"
        )
        results = run_checks(path, select=["VC328"])
        assert [r.severity for r in results] == [Severity.INFO]

    @pytest.mark.parametrize("source", [_NOT_REPORTED, _IMPORTED_NOT_USED])
    def test_fails_when_callback_is_not_wrapped(self, connector_src, source):
        path = connector_src(("src/main.py", source), connector_type="EXTERNAL_IMPORT")
        results = run_checks(path, select=["VC328"])
        assert len(results) == 1
        assert results[0].severity == Severity.ERROR
        assert "not wrapped" in results[0].message
        assert results[0].suggestion

    @pytest.mark.parametrize("source", [_SWALLOWED, _BARE_EXCEPT_SWALLOWED])
    def test_fails_when_top_level_except_swallows(self, connector_src, source):
        path = connector_src(("src/main.py", source), connector_type="EXTERNAL_IMPORT")
        results = run_checks(path, select=["VC328"])
        assert len(results) == 1
        assert results[0].severity == Severity.ERROR
        assert "swallows" in results[0].message
        assert results[0].line == 9
        assert results[0].suggestion

    def test_fails_on_error_store_use(self, connector_src):
        path = connector_src(
            ("src/main.py", _ERROR_STORE), connector_type="EXTERNAL_IMPORT"
        )
        results = run_checks(path, select=["VC328"])
        assert results
        assert all(r.severity == Severity.ERROR for r in results)
        assert all("ErrorStore" in r.message for r in results)

    @pytest.mark.parametrize(
        "source",
        [
            _ALIASED,
            _MODULE_ATTRIBUTE,
            _MODULE_ALIAS_CALL,
            _SUBMODULE_IMPORT,
            _RAISE_FROM_OK,
            _TRY_IN_LOOP_OK,
            _TRY_IN_TRY_OK,
            _TUPLE_SPECIFIC_OK,
        ],
    )
    def test_passes_other_valid_forms(self, connector_src, source):
        path = connector_src(("src/main.py", source), connector_type="EXTERNAL_IMPORT")
        results = run_checks(path, select=["VC328"])
        assert [r.severity for r in results] == [Severity.INFO]

    def test_passes_when_callback_is_wrapped_in_another_file(self, connector_src):
        """The wrapping call is enough: the callback may be defined elsewhere."""
        path = connector_src(
            ("src/main.py", _WRAP_IN_MAIN),
            ("src/connector.py", _CALLBACK_IN_OTHER_FILE),
            connector_type="EXTERNAL_IMPORT",
        )
        results = run_checks(path, select=["VC328"])
        assert [r.severity for r in results] == [Severity.INFO]

    def test_fails_when_decorator_does_not_come_from_the_sdk(self, connector_src):
        path = connector_src(
            ("src/main.py", _NOT_THE_SDK_DECORATOR), connector_type="EXTERNAL_IMPORT"
        )
        results = run_checks(path, select=["VC328"])
        assert len(results) == 1
        assert "not wrapped" in results[0].message

    @pytest.mark.parametrize(
        ("source", "line"),
        [
            (_TUPLE_EXCEPT_SWALLOWED, 9),
            (_TRY_IN_WITH_SWALLOWED, 10),
            (_TRY_IN_IF_SWALLOWED, 10),
            (_CONDITIONAL_RAISE_SWALLOWED, 9),
        ],
    )
    def test_fails_on_other_swallowing_handlers(self, connector_src, source, line):
        path = connector_src(("src/main.py", source), connector_type="EXTERNAL_IMPORT")
        results = run_checks(path, select=["VC328"])
        assert len(results) == 1
        assert results[0].severity == Severity.ERROR
        assert "swallows" in results[0].message
        assert results[0].line == line

    @pytest.mark.parametrize("source", [_SCHEDULED_RERAISE, _SCHEDULED_NO_TRY])
    def test_passes_when_scheduled_callback_lets_errors_escape(
        self, connector_src, source
    ):
        """Without the decorator, the callback given to the scheduler is checked."""
        path = connector_src(("src/main.py", source), connector_type="EXTERNAL_IMPORT")
        results = run_checks(path, select=["VC328"])
        assert [r.severity for r in results] == [Severity.INFO]

    def test_fails_when_scheduled_callback_swallows(self, connector_src):
        path = connector_src(
            ("src/main.py", _SCHEDULED_SWALLOWED), connector_type="EXTERNAL_IMPORT"
        )
        results = run_checks(path, select=["VC328"])
        assert len(results) == 1
        assert "swallows" in results[0].message
        assert results[0].line == 5

    def test_fails_when_scheduled_callback_is_defined_elsewhere(self, connector_src):
        """A callback that cannot be inspected is not accepted without the decorator."""
        path = connector_src(
            ("src/main.py", _SCHEDULED_OTHER_FILE), connector_type="EXTERNAL_IMPORT"
        )
        results = run_checks(path, select=["VC328"])
        assert len(results) == 1
        assert "not wrapped" in results[0].message

    @pytest.mark.parametrize("connector_type", ["INTERNAL_ENRICHMENT", "STREAM"])
    def test_skipped_for_other_connector_types(self, connector_src, connector_type):
        path = connector_src(
            ("src/main.py", _NOT_REPORTED), connector_type=connector_type
        )
        results = run_checks(path, select=["VC328"])
        assert not any(r.severity == Severity.ERROR for r in results)
