"""Tests for Connector._process_callback: a failed run raises its error, so pycti can report it to OpenCTI."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from connector.src.custom.exceptions import (
    GTIConfigurationError,
    GTIReportFetchError,
    GTIWorkProcessingError,
)
from connector.src.octi.connector import Connector

IMPORT_FLAGS = (
    "import_reports",
    "import_threat_actors",
    "import_campaigns",
    "import_malware_families",
    "import_vulnerabilities",
    "import_indicators",
    "import_software_toolkits",
)
RUN_METHODS = {
    "import_reports": "run_report",
    "import_threat_actors": "run_threat_actor",
    "import_campaigns": "run_campaign",
    "import_malware_families": "run_malware_family",
    "import_vulnerabilities": "run_vulnerability",
    "import_indicators": "run_indicators",
    "import_software_toolkits": "run_software_toolkit",
}


def _make_connector(*enabled: str) -> Connector:
    """Build a Connector whose GTI config enables only the given imports."""
    gti_config = SimpleNamespace(**{flag: flag in enabled for flag in IMPORT_FLAGS})
    config = MagicMock()
    config.get_config_class.return_value = gti_config
    helper = MagicMock()
    helper.get_state.return_value = {}
    return Connector(config, helper)


def _orchestrator(failures: dict[str, Exception]) -> MagicMock:
    """Fake orchestrator whose run methods raise the given errors."""
    orchestrator = MagicMock()
    for flag, method in RUN_METHODS.items():
        setattr(orchestrator, method, AsyncMock(side_effect=failures.get(flag)))
    return orchestrator


def _call(connector: Connector, orchestrator: MagicMock) -> None:
    with patch("connector.src.octi.connector.Orchestrator", return_value=orchestrator):
        connector._process_callback()


def test_given_a_successful_run_when_callback_then_nothing_is_raised() -> None:
    """A run without error ends normally and its works are closed without error."""
    connector = _make_connector("import_reports")
    connector.work_manager = MagicMock()

    _call(connector, _orchestrator({}))

    connector.work_manager.process_all_remaining_works.assert_called_once_with(
        error_flag=False, error_message=None
    )


@pytest.mark.parametrize("flag", IMPORT_FLAGS)
def test_given_a_failing_import_when_callback_then_its_error_is_raised(
    flag: str,
) -> None:
    """The original error reaches pycti, and the works are closed in error."""
    connector = _make_connector(flag)
    connector.work_manager = MagicMock()
    error = RuntimeError("OpenCTI API unavailable")

    with pytest.raises(RuntimeError) as raised:
        _call(connector, _orchestrator({flag: error}))

    assert raised.value is error
    connector.work_manager.process_all_remaining_works.assert_called_once()
    kwargs = connector.work_manager.process_all_remaining_works.call_args.kwargs
    assert kwargs["error_flag"] is True


def test_given_one_failing_import_when_callback_then_the_others_still_run() -> None:
    """A failure on one import does not stop the others: it is raised at the end."""
    connector = _make_connector("import_reports", "import_threat_actors")
    connector.work_manager = MagicMock()
    orchestrator = _orchestrator({"import_reports": RuntimeError("Invalid apiKey")})

    with pytest.raises(RuntimeError, match="Invalid apiKey"):
        _call(connector, orchestrator)

    orchestrator.run_report.assert_awaited_once()
    orchestrator.run_threat_actor.assert_awaited_once()


def test_given_a_known_gti_error_when_callback_then_it_is_logged_with_its_details() -> (
    None
):
    """A GTI error is logged with its reason, and closes the works with its type and reason."""
    connector = _make_connector("import_reports")
    connector.work_manager = MagicMock()
    error = GTIReportFetchError(
        "HTTP 401 Unauthorized", endpoint="/collections", status_code="401"
    )

    with pytest.raises(GTIReportFetchError):
        _call(connector, _orchestrator({"import_reports": error}))

    errors = {
        call.args[0]: call.kwargs.get("meta")
        for call in connector._logger.error.call_args_list
    }
    assert errors["GTI error"] == {"prefix": "[Connector]", "error": str(error)}
    assert "HTTP 401 Unauthorized" in str(error)
    assert "Unexpected error" not in errors
    connector.work_manager.process_all_remaining_works.assert_called_once_with(
        error_flag=True,
        error_message=(
            "GTIReportFetchError: API error at endpoint: "
            "Error fetching reports: HTTP 401 Unauthorized"
        ),
    )


def test_given_an_unknown_error_when_callback_then_it_is_logged_as_unexpected() -> None:
    """An error that is not a GTI error is still logged as unexpected."""
    connector = _make_connector("import_reports")
    connector.work_manager = MagicMock()

    with pytest.raises(RuntimeError):
        _call(connector, _orchestrator({"import_reports": RuntimeError("boom")}))

    errors = [call.args[0] for call in connector._logger.error.call_args_list]
    assert "Unexpected error" in errors
    assert "GTI error" not in errors


def test_given_a_work_processing_error_when_callback_then_it_is_raised() -> None:
    """A batch that cannot be sent is raised, and closes the works in error."""
    connector = _make_connector("import_reports")
    connector.work_manager = MagicMock()
    error = GTIWorkProcessingError("Bundle sending failed", work_id="work-1")

    with pytest.raises(GTIWorkProcessingError):
        _call(connector, _orchestrator({"import_reports": error}))

    connector.work_manager.process_all_remaining_works.assert_called_once_with(
        error_flag=True,
        error_message="Work processing error: Error processing work: Bundle sending failed",
    )
    warnings = [call.args[0] for call in connector._logger.warning.call_args_list]
    assert "Work processing error" in warnings


def test_given_the_sequential_processing_when_imports_run_then_each_one_is_awaited_in_order() -> (
    None
):
    """The sequential processing goes through every import type, one after the other."""
    connector = _make_connector(*IMPORT_FLAGS)
    connector._process_import_type = AsyncMock()

    asyncio.run(
        connector._process_gti_sequential(
            connector._config.get_config_class.return_value, *([True] * 7)
        )
    )

    assert [
        call.args[0] for call in connector._process_import_type.await_args_list
    ] == [
        "reports",
        "threat actors",
        "campaigns",
        "malware families",
        "vulnerabilities",
        "indicators",
        "software toolkits",
    ]


def test_given_an_invalid_configuration_when_callback_then_its_error_is_raised() -> (
    None
):
    """A configuration error is raised too, after the works are closed in error."""
    connector = _make_connector("import_reports")
    connector.work_manager = MagicMock()
    connector._config.get_config_class.side_effect = ValueError("bad value")

    with pytest.raises(GTIConfigurationError, match="bad value"):
        connector._process_callback()

    kwargs = connector.work_manager.process_all_remaining_works.call_args.kwargs
    assert kwargs["error_flag"] is True
