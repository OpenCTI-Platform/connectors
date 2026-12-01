"""Tests for Connector._process_callback: a failed run raises its error, so pycti can report it to OpenCTI."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from connector.src.custom.exceptions import GTIConfigurationError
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
