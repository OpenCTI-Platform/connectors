# pragma: no cover # Do not compute coverage on test files
# type: ignore
"""Offer tests for ``python -m connectors_sdk``."""

import runpy
from unittest.mock import patch


def test_python_dash_m_runs_the_runner():
    with patch("connectors_sdk.runner.main") as main_mock:
        runpy.run_module("connectors_sdk", run_name="__main__")

    main_mock.assert_called_once_with()
