"""HYGIENE_MAX_WORKERS is deprecated: still accepted, ignored, and announced."""

import os
import warnings

import pytest
from src import ConnectorSettings
from src.connector.hygiene import HygieneConnector


@pytest.mark.parametrize("value", ["1", "100", "500"])
def test_max_workers_is_still_accepted(mock_opencti, mock_helper, value):
    # Legacy configurations must keep starting
    os.environ["HYGIENE_MAX_WORKERS"] = value

    config = ConnectorSettings()

    assert "max_workers" in config.hygiene.model_fields_set


def test_max_workers_set_logs_a_deprecation_warning(mock_opencti, mock_helper):
    os.environ["HYGIENE_MAX_WORKERS"] = "100"
    config = ConnectorSettings()

    with warnings.catch_warnings():
        # Reading the deprecated field itself would raise a Python warning
        warnings.filterwarnings("error", message=".*is ignored.*")
        HygieneConnector(config, mock_helper)

    mock_helper.connector_logger.warning.assert_called_once()
    assert "HYGIENE_MAX_WORKERS is deprecated" in (
        mock_helper.connector_logger.warning.call_args.args[0]
    )


def test_max_workers_unset_logs_no_warning(mock_opencti, mock_helper):
    config = ConnectorSettings()

    HygieneConnector(config, mock_helper)

    assert "max_workers" not in config.hygiene.model_fields_set
    mock_helper.connector_logger.warning.assert_not_called()


def test_max_workers_does_not_size_the_thread_pool(mock_opencti, mock_helper):
    os.environ["HYGIENE_MAX_WORKERS"] = "100"

    connector = HygieneConnector(ConnectorSettings(), mock_helper)

    # The callback waits for each message: one worker is enough
    assert connector.max_workers == 1
