"""Errors are raised to pycti, and a playbook always gets one bundle."""

import threading
from concurrent.futures import Future

import pytest
from src.connector.hygiene import HygieneConnector

ORIGINAL_ERROR_MESSAGE = "observable has no type"
ORIGINAL_STIX_OBJECTS = [{"id": "indicator--1", "type": "indicator", "labels": []}]


@pytest.fixture()
def connector(mock_opencti, mock_config, mock_helper) -> HygieneConnector:
    # Not a playbook, unless a test says so
    mock_helper.playbook = None
    return HygieneConnector(mock_config, mock_helper)


def _in_playbook(connector: HygieneConnector) -> None:
    """pycti sets `helper.playbook` for the messages that come from a playbook."""
    connector.helper.playbook = {"execution_id": "execution-id", "step_id": "step-id"}


def _indicator_message() -> dict:
    """An enrichment message about an indicator."""
    return {
        "enrichment_entity": {"entity_type": "Indicator", "id": "indicator-id"},
        "stix_entity": {"id": "indicator--1", "type": "indicator"},
        "stix_objects": [{"id": "indicator--1", "type": "indicator", "labels": []}],
    }


def _make_conversion_fail(connector: HygieneConnector) -> None:
    # An observable without a type fails on ".lower()"
    connector.helper.get_attribute_in_extension.return_value = [
        {"type": None, "value": "example.com"}
    ]


def test_convert_indicator_lets_the_original_error_propagate(connector):
    connector.helper.get_attribute_in_extension.side_effect = RuntimeError(
        ORIGINAL_ERROR_MESSAGE
    )

    with pytest.raises(RuntimeError, match=ORIGINAL_ERROR_MESSAGE):
        connector._convert_indicator_to_observables(
            {"entity_type": "Indicator", "id": "indicator-id"}
        )


def test_process_message_raises_the_error_of_the_work(connector):
    _make_conversion_fail(connector)

    # Raised in the callback: pycti marks the work as failed in OpenCTI
    with pytest.raises(AttributeError, match="lower"):
        connector._process_message(_indicator_message())

    # The error is counted once, and no task stays active
    assert connector.stats["errors"] == 1
    assert connector.stats["active_tasks"] == 0


def test_successful_message_is_unchanged(connector):
    connector.helper.get_attribute_in_extension.return_value = []

    result = connector._process_message(_indicator_message())

    # The result of the work is the one pycti shows in OpenCTI
    assert result == "No warning list matches found."
    assert connector.stats["total_processed"] == 1
    assert connector.stats["errors"] == 0
    connector.helper.send_stix2_bundle.assert_not_called()


def test_playbook_gets_the_original_bundle_before_the_error(connector, mocker):
    _in_playbook(connector)

    def edit_then_fail(stix_objects, *_args):
        stix_objects[0]["labels"].append("half-done")
        raise RuntimeError(ORIGINAL_ERROR_MESSAGE)

    mocker.patch.object(connector, "_process_entity", side_effect=edit_then_fail)

    with pytest.raises(RuntimeError, match=ORIGINAL_ERROR_MESSAGE):
        connector._process_message(_indicator_message())

    # Exactly one bundle, with the objects as they were received
    connector.helper.stix2_create_bundle.assert_called_once_with(ORIGINAL_STIX_OBJECTS)
    connector.helper.send_stix2_bundle.assert_called_once()


def test_no_bundle_is_sent_for_a_failing_non_playbook_message(connector):
    _make_conversion_fail(connector)

    with pytest.raises(AttributeError):
        connector._process_message(_indicator_message())

    # The work is closed in error without any bundle
    connector.helper.send_stix2_bundle.assert_not_called()


def test_no_second_bundle_is_sent_when_the_error_comes_after_the_send(
    connector, mocker
):
    _in_playbook(connector)
    mocker.patch.object(connector, "_process_entity", return_value="found")
    # The statistics are logged every 100 messages: make that step fail
    connector.stats["total_processed"] = 99
    mocker.patch.object(
        connector, "_log_statistics", side_effect=RuntimeError(ORIGINAL_ERROR_MESSAGE)
    )

    with pytest.raises(RuntimeError, match=ORIGINAL_ERROR_MESSAGE):
        connector._process_message(_indicator_message())

    connector.helper.send_stix2_bundle.assert_called_once()


def test_error_is_not_hidden_by_a_failing_bundle_send(connector):
    _in_playbook(connector)
    _make_conversion_fail(connector)
    connector.helper.send_stix2_bundle.side_effect = ConnectionError("queue down")

    with pytest.raises(AttributeError, match="lower"):
        connector._process_message(_indicator_message())

    connector.helper.connector_logger.warning.assert_called_once()


def test_enriched_bundle_send_failure_falls_back_to_the_original_bundle(
    connector, mocker
):
    _in_playbook(connector)
    mocker.patch.object(connector, "_process_entity", return_value="found")
    connector.helper.send_stix2_bundle.side_effect = [
        ConnectionError("queue down"),
        None,
    ]

    with pytest.raises(ConnectionError, match="queue down"):
        connector._process_message(_indicator_message())

    assert connector.helper.send_stix2_bundle.call_count == 2
    connector.helper.stix2_create_bundle.assert_called_with(ORIGINAL_STIX_OBJECTS)


def test_original_bundle_is_sent_when_the_work_cannot_be_submitted(connector, mocker):
    _in_playbook(connector)
    mocker.patch.object(
        connector.thread_pool,
        "submit",
        side_effect=RuntimeError(ORIGINAL_ERROR_MESSAGE),
    )

    with pytest.raises(RuntimeError, match=ORIGINAL_ERROR_MESSAGE):
        connector._process_message(_indicator_message())

    connector.helper.send_stix2_bundle.assert_called_once()
    assert connector.stats["active_tasks"] == 0


def test_nothing_is_sent_when_the_work_of_a_non_playbook_cannot_be_submitted(
    connector, mocker
):
    mocker.patch.object(
        connector.thread_pool,
        "submit",
        side_effect=RuntimeError(ORIGINAL_ERROR_MESSAGE),
    )

    with pytest.raises(RuntimeError, match=ORIGINAL_ERROR_MESSAGE):
        connector._process_message(_indicator_message())

    connector.helper.send_stix2_bundle.assert_not_called()


def test_playbook_gets_one_bundle_when_the_bookkeeping_after_submit_fails(
    connector, mocker
):
    _in_playbook(connector)
    mocker.patch.object(connector, "_process_entity", return_value="found")
    # The error comes after the work was submitted: the worker sends the bundle
    mocker.patch.object(
        connector.helper, "log_debug", side_effect=RuntimeError(ORIGINAL_ERROR_MESSAGE)
    )

    with pytest.raises(RuntimeError, match=ORIGINAL_ERROR_MESSAGE):
        connector._process_message(_indicator_message())

    connector.helper.send_stix2_bundle.assert_called_once()


def test_playbook_gets_the_original_bundle_when_there_is_no_hit(connector, mocker):
    _in_playbook(connector)
    mocker.patch.object(connector, "_process_entity", return_value=None)

    connector._process_message(_indicator_message())

    connector.helper.stix2_create_bundle.assert_called_once_with(ORIGINAL_STIX_OBJECTS)
    connector.helper.send_stix2_bundle.assert_called_once()


def test_nothing_is_sent_when_there_is_no_hit_outside_a_playbook(connector, mocker):
    mocker.patch.object(connector, "_process_entity", return_value=None)

    connector._process_message(_indicator_message())

    connector.helper.send_stix2_bundle.assert_not_called()


@pytest.mark.parametrize("playbook", [True, False])
def test_one_bundle_is_sent_on_a_hit(connector, mocker, playbook):
    if playbook:
        _in_playbook(connector)

    def tag_the_objects(stix_objects, *_args):
        stix_objects[0]["labels"].append("hygiene")
        return "found on a warning list"

    mocker.patch.object(connector, "_process_entity", side_effect=tag_the_objects)

    connector._process_message(_indicator_message())

    connector.helper.stix2_create_bundle.assert_called_once_with(
        [{"id": "indicator--1", "type": "indicator", "labels": ["hygiene"]}]
    )
    connector.helper.send_stix2_bundle.assert_called_once()


def test_process_result_does_not_send_a_bundle(connector):
    hits = connector.warninglists.search("www.google.com")
    assert len(hits) >= 1

    connector.process_result(
        warninglist_hits=hits,
        stix_objects=[],
        stix_entity={"type": "domain-name", "value": "www.google.com", "labels": []},
        opencti_entity={"entity_type": "Indicator", "value": "www.google.com"},
        use_parent=False,
    )

    # The bundle is sent once per message, by the worker
    connector.helper.send_stix2_bundle.assert_not_called()


def test_run_listens_with_the_callback_and_stops(connector):
    connector.run()

    connector.helper.listen.assert_called_once_with(
        message_callback=connector._process_message
    )
    assert connector.shutdown is True


def test_run_stops_and_raises_when_listening_fails(connector):
    connector.helper.listen.side_effect = RuntimeError(ORIGINAL_ERROR_MESSAGE)

    with pytest.raises(RuntimeError, match=ORIGINAL_ERROR_MESSAGE):
        connector.run()

    assert connector.shutdown is True


def test_stop_logs_the_task_errors_without_raising(connector):
    failing_task: Future = Future()
    connector.active_futures.append(failing_task)
    threading.Timer(
        0.1, failing_task.set_exception, args=[RuntimeError(ORIGINAL_ERROR_MESSAGE)]
    ).start()

    # pycti already got the error from the callback: a clean stop stays clean
    connector.stop()

    connector.helper.connector_logger.warning.assert_called_once()
    assert connector.shutdown is True
    with pytest.raises(RuntimeError):
        connector.thread_pool.submit(lambda: None)


def test_stop_waits_for_a_slow_task_without_failing_it(connector):
    slow_task: Future = Future()
    connector.active_futures.append(slow_task)
    threading.Timer(0.2, slow_task.set_result, args=["done"]).start()

    # No timeout: a task that ends successfully is not reported as a failure
    connector.stop()

    assert slow_task.done()
    assert connector.shutdown is True


def test_stop_does_not_raise_without_task_error(connector):
    connector.stop()

    assert connector.shutdown is True
