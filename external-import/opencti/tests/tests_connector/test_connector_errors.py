"""Errors outside the per-URL loop are re-raised, so pycti reports them to OpenCTI."""

import urllib.error
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from connector import OpenCTI

WORK_ID = "work-id"
URLS = ["https://example.test/sectors.json", "https://example.test/geography.json"]


def _make_connector(send_error=None) -> OpenCTI:
    helper = MagicMock()
    helper.get_state.return_value = None
    helper.api.work.initiate_work.return_value = WORK_ID
    helper.send_stix2_bundle.side_effect = send_error
    config = SimpleNamespace(
        config=SimpleNamespace(
            interval=7,
            remove_creator=False,
            sectors_file_url=URLS[0],
            geography_file_url=URLS[1],
            companies_file_url="",
        )
    )
    return OpenCTI(config=config, helper=helper)


def _bundle() -> dict:
    return {"type": "bundle", "objects": []}


def test_run_uses_the_scheduler_of_pycti():
    connector = _make_connector()

    connector.run()

    connector.helper.schedule_process.assert_called_once_with(
        message_callback=connector.process_data, duration_period=60
    )


def test_successful_run_stores_the_state_and_closes_the_work():
    connector = _make_connector()

    with patch.object(connector, "retrieve_data", return_value=_bundle()):
        connector.process_data()

    assert connector.helper.send_stix2_bundle.call_count == len(connector.urls)
    connector.helper.set_state.assert_called_once()
    args = connector.helper.api.work.to_processed.call_args.args
    assert args[0] == WORK_ID
    assert len(args) == 2


def test_unreachable_url_is_skipped_until_the_next_run():
    connector = _make_connector()

    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
        connector.process_data()

    connector.helper.set_state.assert_called_once()
    connector.helper.api.work.to_processed.assert_called_once()
    assert connector.helper.api.work.to_processed.call_args.args[0] == WORK_ID


def test_failed_send_is_skipped_until_the_next_run():
    connector = _make_connector(send_error=RuntimeError("RabbitMQ unreachable"))

    with patch.object(connector, "retrieve_data", return_value=_bundle()):
        connector.process_data()

    assert connector.helper.send_stix2_bundle.call_count == len(connector.urls)
    connector.helper.set_state.assert_called_once()


def test_failure_outside_the_url_loop_closes_the_work_and_re_raises():
    connector = _make_connector()
    connector.helper.set_state.side_effect = RuntimeError("API down")

    with patch.object(connector, "retrieve_data", return_value=_bundle()):
        with pytest.raises(RuntimeError, match="API down"):
            connector.process_data()

    connector.helper.api.work.to_processed.assert_called_once_with(
        WORK_ID, "API down", True
    )


def test_failure_before_the_work_exists_is_re_raised():
    connector = _make_connector()
    connector.helper.api.work.initiate_work.side_effect = RuntimeError("API down")

    with pytest.raises(RuntimeError, match="API down"):
        connector.process_data()

    connector.helper.api.work.to_processed.assert_not_called()
