import json
from unittest.mock import MagicMock

import pytest
from logrhythm import LogrhythmConnector, check_helper

PAYLOAD = {
    "name": "1.2.3.4",
    "extensions": {"ext": {"main_observable_type": "IPv4-Addr"}},
}


class _StopLoop(Exception):
    """Raised by the queue mock to end the endless consume loop."""


def _message(event: str, data: dict = PAYLOAD) -> MagicMock:
    message = MagicMock()
    message.event = event
    message.id = "1-0"
    message.data = json.dumps({"data": data})
    return message


def _consume_once(message, ignore_types=()):
    helper = MagicMock()
    lr_list = MagicMock()
    queue = MagicMock()
    queue.get.side_effect = [message, _StopLoop()]
    connector = LogrhythmConnector(helper, lr_list, queue, list(ignore_types), 1)

    with pytest.raises(_StopLoop):
        connector._consume()
    return helper, lr_list


def test_create_event_should_create_the_list_item():
    _, lr_list = _consume_once(_message("create"))

    lr_list.create.assert_called_once()


def test_update_event_should_update_the_list_item():
    _, lr_list = _consume_once(_message("update"))

    lr_list.update.assert_called_once()


def test_delete_event_should_delete_the_list_item():
    _, lr_list = _consume_once(_message("delete"))

    lr_list.delete.assert_called_once()


def test_filtered_type_should_skip_the_list_update():
    data = {**PAYLOAD, "type": "label"}
    helper, lr_list = _consume_once(_message("create", data), ignore_types=["label"])

    lr_list.create.assert_not_called()
    assert "filtered" in helper.connector_logger.debug.call_args.args[0]


def test_consume_should_stop_the_process_when_processing_fails(monkeypatch):
    helper = MagicMock()
    connector = LogrhythmConnector(helper, MagicMock(), MagicMock(), [], 1)
    connector._consume = MagicMock(side_effect=RuntimeError("boom"))
    exit_process = MagicMock()
    monkeypatch.setattr("logrhythm.os._exit", exit_process)

    connector.consume()

    exit_process.assert_called_once_with(1)
    helper.connector_logger.error.assert_any_call(
        "an error occurred while consuming messages"
    )


def test_check_helper_should_refuse_a_placeholder_live_stream_id():
    helper = MagicMock(connect_live_stream_id="ChangeMe")

    with pytest.raises(SystemExit):
        check_helper(helper)

    helper.connector_logger.error.assert_called_once_with("missing Live Stream ID")


def test_start_should_warn_when_the_list_cannot_be_initialised(monkeypatch):
    helper = MagicMock()
    lr_list = MagicMock()
    lr_list.init.return_value = False
    monkeypatch.setattr(LogrhythmConnector, "register_producer", MagicMock())
    monkeypatch.setattr(LogrhythmConnector, "start_consumers", MagicMock())
    connector = LogrhythmConnector(helper, lr_list, MagicMock(), [], 1)

    connector.start()

    helper.connector_logger.warning.assert_called_once_with("unable to create lr_list")
