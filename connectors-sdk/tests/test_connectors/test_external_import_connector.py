# pragma: no cover
# type: ignore
import logging
from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from connectors_sdk.connectors.external_import.base_data_processor import (
    BaseDataProcessor,
)
from connectors_sdk.connectors.external_import.external_import_connector import (
    ExternalImportConnector,
)
from connectors_sdk.exceptions.connector_errors import (
    DataConversionError,
    ProviderApiServerError,
)
from connectors_sdk.exceptions.error_store import ErrorStore
from connectors_sdk.settings.base_settings import BaseExternalImportConnectorSettings
from connectors_sdk.states.states import ExternalImportConnectorState

PATCH_HELPER = "connectors_sdk.connectors.external_import.external_import_connector.OpenCTIConnectorHelper"


@pytest.fixture(autouse=True)
def not_recording():
    """Stop recording and empty the shared store before and after each test."""
    ErrorStore().stop_recording()
    yield
    ErrorStore().stop_recording()


class DummyProcessor(BaseDataProcessor):
    work_name = "Dummy Import"

    def collect(self) -> list[str]:
        return ["raw"]

    def transform(self, data: Any) -> list[Any]:
        return [f"stix-{d}" for d in data]


class FailingProcessor(BaseDataProcessor):
    work_name = "Failing Import"

    def collect(self) -> Any:
        raise RuntimeError("collect failed")

    def transform(self, data: Any) -> list[Any]:
        return []


def _make_helper_mock() -> MagicMock:
    helper = MagicMock()
    helper.connect_id = "test-connector-id"
    helper.api.work.initiate_work.return_value = "w-1"
    helper.api.work.to_processed.return_value = None
    helper.api.work.delete.return_value = None
    helper.stix2_create_bundle.return_value = '{"type": "bundle"}'
    helper.send_stix2_bundle.return_value = ["b1"]
    helper.get_state.return_value = {}
    helper.set_state.return_value = None
    helper.force_ping.return_value = None
    helper.schedule_process.return_value = None
    return helper


def _make_state_mock() -> MagicMock:
    state = MagicMock()
    state.last_run = None
    return state


class TestExternalImportConnector:
    def test_logger_is_named_after_the_module(self):
        class MyConnector(ExternalImportConnector):
            pass

        assert ExternalImportConnector.logger.name == (
            "connectors_sdk.connectors.external_import.external_import_connector"
        )
        assert MyConnector.logger.name == __name__

    def test_parameterized_connector_logger_is_named_after_its_module(self):
        class MyConnector(
            ExternalImportConnector[
                BaseExternalImportConnectorSettings, ExternalImportConnectorState
            ]
        ):
            pass

        assert issubclass(MyConnector, ExternalImportConnector)
        assert MyConnector.logger.name == __name__

    def test_init_parameterized(self, mock_settings: MagicMock):
        proc = DummyProcessor()
        connector = ExternalImportConnector[
            BaseExternalImportConnectorSettings, ExternalImportConnectorState
        ](settings=mock_settings, data_processors=[proc])
        assert connector.settings is mock_settings
        assert connector.data_processors == [proc]

    def test_init_without_state_uses_the_default_state(self, mock_settings: MagicMock):
        proc = DummyProcessor()
        unparameterized = ExternalImportConnector(
            settings=mock_settings, data_processors=[proc]
        )
        parameterized = ExternalImportConnector[
            BaseExternalImportConnectorSettings, ExternalImportConnectorState
        ](settings=mock_settings, data_processors=[proc])

        assert type(unparameterized.state) is ExternalImportConnectorState
        assert type(parameterized.state) is ExternalImportConnectorState

    def test_init_parameterized_with_state(self, mock_settings: MagicMock):
        state = _make_state_mock()
        connector = ExternalImportConnector[
            BaseExternalImportConnectorSettings, ExternalImportConnectorState
        ](settings=mock_settings, data_processors=[DummyProcessor()], state=state)
        assert connector.state is state

    def test_init(self, mock_settings: MagicMock):
        proc = DummyProcessor()
        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[proc]
        )
        assert connector.settings is mock_settings
        assert connector.data_processors == [proc]

    def test_init_empty_processors_raises(self, mock_settings: MagicMock):
        with pytest.raises(ValueError, match="At least one BaseDataProcessor"):
            ExternalImportConnector(settings=mock_settings, data_processors=[])

    @patch(PATCH_HELPER)
    def test_init_dependencies_wires_up_components(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        mock_helper_cls.return_value = _make_helper_mock()

        proc = DummyProcessor()
        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[proc]
        )
        connector._init_dependencies()

        assert connector.logger is not None
        assert connector.state is not None
        assert proc.settings is mock_settings
        assert proc.logger is not None
        assert proc.state is connector.state
        assert proc.work_manager is not None

    @patch(PATCH_HELPER)
    def test_init_dependencies_custom_state(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        mock_helper_cls.return_value = _make_helper_mock()

        custom_state = MagicMock()
        proc = DummyProcessor()
        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[proc], state=custom_state
        )
        connector._init_dependencies()

        assert connector.state is custom_state
        assert proc.state is custom_state

    @patch(PATCH_HELPER)
    def test_callback_success(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock, caplog
    ):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper
        state = _make_state_mock()
        caplog.set_level(logging.INFO)

        proc = DummyProcessor()
        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[proc], state=state
        )
        connector._init_dependencies()
        connector.callback()

        state.load.assert_called_once_with(force=True)
        state.save.assert_called_once()
        assert state.last_run is not None
        assert caplog.records[-1].getMessage() == "Connector's run completed"

    @patch(PATCH_HELPER)
    def test_callback_with_last_run(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper
        state = _make_state_mock()
        state.last_run = datetime(2025, 1, 1, tzinfo=timezone.utc)

        proc = DummyProcessor()
        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[proc], state=state
        )
        connector._init_dependencies()
        connector.callback()

        state.save.assert_called_once()

    @patch(PATCH_HELPER)
    def test_callback_processor_exception_is_logged(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock, caplog
    ):
        mock_helper_cls.return_value = _make_helper_mock()
        state = _make_state_mock()

        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[FailingProcessor()], state=state
        )
        connector._init_dependencies()
        connector.callback()

        [record] = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert record.getMessage() == "Data processor failed"
        assert record.attributes == {
            "data_processor": "FailingProcessor",
            "error": "collect failed",
        }
        assert record.exc_info is not None

    @patch(PATCH_HELPER)
    def test_callback_failing_processor_does_not_stop_the_next_ones(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper
        state = _make_state_mock()

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[FailingProcessor(), DummyProcessor()],
            state=state,
        )
        connector._init_dependencies()
        connector.callback()

        helper.send_stix2_bundle.assert_called_once()

    @patch(PATCH_HELPER)
    def test_callback_failing_processor_discards_state_changes(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock, caplog
    ):
        class CheckpointState(ExternalImportConnectorState):
            cursor: str | None = None
            pages: list[int] | None = None

        class CheckpointProcessor(DummyProcessor):
            """Move the checkpoints, as a processor does when it succeeds."""

            def collect(self) -> list[str]:
                self.state.cursor = "B"
                return ["raw"]

        class CheckpointThenFailProcessor(FailingProcessor):
            """Change the state, then fail."""

            def collect(self) -> Any:
                self.state.cursor = "C"
                self.state.pages.append(2)  # changed in place
                self.state.legacy_key = "changed"  # extra field loaded from OpenCTI
                self.state.new_key = "added"  # extra field added by the processor
                raise RuntimeError("collect failed")

        helper = _make_helper_mock()
        helper.get_state.return_value = {
            "cursor": "A",
            "pages": [1],
            "legacy_key": "x",
        }
        mock_helper_cls.return_value = helper
        caplog.set_level(logging.INFO)

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[CheckpointProcessor(), CheckpointThenFailProcessor()],
            state=CheckpointState(),
        )
        connector._init_dependencies()
        connector.callback()

        # Saved with the first processor's change, without the failing one's
        helper.set_state.assert_called_once()
        saved = helper.set_state.call_args.args[0]
        assert saved["last_run"] is not None
        assert {k: v for k, v in saved.items() if k != "last_run"} == {
            "cursor": "B",
            "pages": [1],
            "legacy_key": "x",
        }
        assert caplog.records[-1].getMessage() == "Connector's run completed"

    @patch(PATCH_HELPER)
    def test_callback_records_an_unexpected_processor_error_as_it_is(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        mock_helper_cls.return_value = _make_helper_mock()

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[FailingProcessor()],
            state=_make_state_mock(),
        )
        connector._init_dependencies()
        ErrorStore().start_recording()
        connector.callback()

        [error] = ErrorStore().stop_recording()
        assert type(error) is RuntimeError
        assert str(error) == "collect failed"

    @patch(PATCH_HELPER)
    def test_callback_records_a_raised_connector_error_once(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        class ConnectorErrorProcessor(BaseDataProcessor):
            work_name = "Source down"

            def collect(self) -> Any:
                raise ProviderApiServerError("source down")

            def transform(self, data: Any) -> list[Any]:
                return []

        mock_helper_cls.return_value = _make_helper_mock()

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[ConnectorErrorProcessor()],
            state=_make_state_mock(),
        )
        connector._init_dependencies()
        ErrorStore().start_recording()
        connector.callback()

        [error] = ErrorStore().stop_recording()
        assert type(error) is ProviderApiServerError

    @patch(PATCH_HELPER)
    def test_callback_handled_error_is_recorded_and_the_state_saved(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        class SkippingProcessor(DummyProcessor):
            """Skip one item: the error is handled, so the processor succeeds."""

            def transform(self, data: Any) -> list[Any]:
                try:
                    raise DataConversionError("item skipped")
                except DataConversionError:
                    return []

        mock_helper_cls.return_value = _make_helper_mock()
        state = _make_state_mock()

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[SkippingProcessor()],
            state=state,
        )
        connector._init_dependencies()
        ErrorStore().start_recording()
        connector.callback()

        [error] = ErrorStore().stop_recording()
        assert type(error) is DataConversionError
        state.save.assert_called_once()
        assert state.last_run is not None

    @patch(PATCH_HELPER)
    def test_callback_state_load_error_stops_the_run(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper
        state = _make_state_mock()
        state.load.side_effect = RuntimeError("load failed")

        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[DummyProcessor()], state=state
        )
        connector._init_dependencies()

        with pytest.raises(RuntimeError, match="load failed"):
            connector.callback()
        helper.send_stix2_bundle.assert_not_called()
        state.save.assert_not_called()

    @pytest.mark.parametrize("stop", [KeyboardInterrupt(), SystemExit(3)])
    @patch(PATCH_HELPER)
    def test_callback_stop_is_raised_as_it_is(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock, stop
    ):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper
        state = _make_state_mock()

        class StoppingProcessor(DummyProcessor):
            def collect(self) -> list[str]:
                raise stop

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[StoppingProcessor(), DummyProcessor()],
            state=state,
        )
        connector._init_dependencies()

        with pytest.raises(type(stop)) as exc_info:
            connector.callback()
        assert exc_info.value is stop
        helper.send_stix2_bundle.assert_not_called()
        state.save.assert_not_called()

    @patch(PATCH_HELPER)
    def test_start(self, mock_helper_cls: MagicMock, mock_settings: MagicMock):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper

        proc = DummyProcessor()
        connector = ExternalImportConnector(
            settings=mock_settings, data_processors=[proc]
        )
        connector.start()

        helper.schedule_process.assert_called_once()
        kwargs = helper.schedule_process.call_args.kwargs
        assert kwargs["duration_period"] == 3600.0
        assert kwargs["message_callback"].__wrapped__ == connector.callback

    @patch(PATCH_HELPER)
    def test_start_wraps_an_overridden_callback(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper

        class MyConnector(ExternalImportConnector):
            def callback(self) -> None:
                raise ProviderApiServerError("source down")

        connector = MyConnector(
            settings=mock_settings,
            data_processors=[DummyProcessor()],
            state=_make_state_mock(),
        )
        connector.start()

        message_callback = helper.schedule_process.call_args.kwargs["message_callback"]
        with pytest.raises(ExceptionGroup) as exc_info:
            message_callback()
        [error] = exc_info.value.exceptions
        assert type(error) is ProviderApiServerError

    @patch(PATCH_HELPER)
    def test_run_reports_every_error_to_pycti(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        class SkipThenFailProcessor(DummyProcessor):
            """Skip one item, then fail with a connector error."""

            def transform(self, data: Any) -> list[Any]:
                try:
                    raise DataConversionError("item skipped")
                except DataConversionError:
                    pass
                raise ProviderApiServerError("source down")

        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[SkipThenFailProcessor(), FailingProcessor()],
            state=_make_state_mock(),
        )
        connector.start()

        message_callback = helper.schedule_process.call_args.kwargs["message_callback"]
        with pytest.raises(ExceptionGroup) as exc_info:
            message_callback()
        assert [type(e) for e in exc_info.value.exceptions] == [
            DataConversionError,
            ProviderApiServerError,
            RuntimeError,
        ]

    @patch(PATCH_HELPER)
    def test_run_without_error_raises_nothing(
        self, mock_helper_cls: MagicMock, mock_settings: MagicMock
    ):
        helper = _make_helper_mock()
        mock_helper_cls.return_value = helper

        connector = ExternalImportConnector(
            settings=mock_settings,
            data_processors=[DummyProcessor()],
            state=_make_state_mock(),
        )
        connector.start()

        message_callback = helper.schedule_process.call_args.kwargs["message_callback"]
        assert message_callback() is None
