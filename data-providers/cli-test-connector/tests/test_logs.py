import logging

import pytest

from cli_test_connector.logs import configure_logging


def test_lines_go_to_standard_error_from_the_chosen_level(
    capsys: pytest.CaptureFixture[str],
) -> None:
    configure_logging("INFO")

    logging.getLogger("cli_test_connector.run").debug("hidden detail")
    logging.getLogger("cli_test_connector.run").info("shown step")

    err = capsys.readouterr().err
    assert "INFO shown step" in err
    assert "hidden detail" not in err


def test_configuring_twice_adds_one_handler() -> None:
    configure_logging("INFO")
    configure_logging("DEBUG")

    assert len(logging.getLogger("cli_test_connector").handlers) == 1
