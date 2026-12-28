"""
Tests for the errors raised by the single MISP calls of MispApiHandler.

The handler no longer hides the failures of its single calls: it re-raises them
as MispApiHandlerError (``raise ... from err``, original message kept) so they
reach the top-level handlers of the connector. Not-found answers (an
``{"errors": ...}`` response) and the startup connection test keep their
fallbacks.
"""

from unittest.mock import MagicMock, PropertyMock, patch

import pytest
from misp_intel_connector.api_handler import (
    LEGACY_DESCRIPTION_COMMENT,
    MispApiHandler,
    MispApiHandlerError,
)
from pymisp import MISPAttribute, MISPEvent, MISPEventReport, MISPObject

EVENT_UUID = "33333333-3333-3333-3333-333333333333"
REPORT_UUID = "44444444-4444-4444-4444-444444444444"
OTHER_REPORT_UUID = "55555555-5555-5555-5555-555555555555"
ATTRIBUTE_UUID = "66666666-6666-6666-6666-666666666666"
ERRORS_RESPONSE = {"errors": ["Something went wrong"]}
REPORT_OK = {"EventReport": {"id": "9"}}


@pytest.fixture
def config():
    config = MagicMock()
    config.misp.url = "https://misp.example.com"
    config.misp.api_key.get_secret_value.return_value = "fake-key"
    config.misp.ssl_verify = True
    config.misp.distribution_level = 2
    config.misp.threat_level = 2
    config.misp.owner_org = None
    config.misp.publish_on_create = False
    config.misp.publish_on_update = False
    config.misp.publish_alert = False
    return config


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.connector_logger = MagicMock()
    return helper


@pytest.fixture
def api_handler(helper, config):
    with patch("misp_intel_connector.api_handler.PyMISP") as mock_pymisp_cls:
        mock_pymisp_cls.return_value = MagicMock()
        handler = MispApiHandler(helper, config)
    return handler


def _existing_event():
    event = MISPEvent()
    event.uuid = EVENT_UUID
    event.info = "Test container"
    event.distribution = 1
    event.threat_level_id = 2
    event.analysis = 2
    return event


def _existing_event_with(*reports, attributes=()):
    event = _existing_event()
    for report in reports:
        event.EventReport.append(report)
    for attribute in attributes:
        event.Attribute.append(attribute)
    return event


def _created_event_response():
    return {"Event": {"id": "1", "uuid": EVENT_UUID, "info": "Test container"}}


def _report_data(uuid=REPORT_UUID):
    return {"name": "Report", "content": "Content", "uuid": uuid, "distribution": 2}


def _event_data(*report_uuids):
    return {
        "info": "Test container",
        "EventReport": [_report_data(uuid) for uuid in report_uuids],
    }


def _existing_report(uuid=REPORT_UUID, **kwargs):
    # Same name, content and distribution as _report_data: no update is needed
    report = MISPEventReport()
    report.from_dict(
        id=7,
        event_id="1",
        name="Report",
        content="Content",
        uuid=uuid,
        distribution=2,
        **kwargs,
    )
    return report


def _legacy_attribute():
    attribute = MISPAttribute()
    attribute.from_dict(
        type="comment",
        category="Other",
        value="Description",
        comment=LEGACY_DESCRIPTION_COMMENT,
        uuid=ATTRIBUTE_UUID,
    )
    return attribute


def _object(name):
    return MISPObject(name, strict=False)


def _prepare_update(api_handler, existing_event):
    api_handler.misp.get_event.return_value = existing_event
    api_handler.misp.update_event.return_value = _created_event_response()


def _assert_incomplete(err, step_count):
    """The combined error: n steps, chained from the first one, with the event."""
    assert f"incomplete: {step_count} step(s) failed" in str(err.value)
    assert isinstance(err.value.__cause__, MispApiHandlerError)
    assert str(err.value.__cause__) in str(err.value)
    assert err.value.event["uuid"] == EVENT_UUID


# --- MispApiHandlerError -----------------------------------------------------


def test_misp_api_handler_error_keeps_the_message_and_defaults_event_to_none():
    err = MispApiHandlerError("boom")

    assert str(err) == "boom"
    assert err.event is None


def test_misp_api_handler_error_carries_the_event():
    event = {"id": "1", "uuid": EVENT_UUID}

    err = MispApiHandlerError("boom", event=event)

    assert str(err) == "boom"
    assert err.event is event


# --- __init__ ----------------------------------------------------------------


def test_init_failure_is_raised_from_the_original_error(helper, config):
    cause = RuntimeError("boom")

    with patch("misp_intel_connector.api_handler.PyMISP", side_effect=cause):
        with pytest.raises(MispApiHandlerError) as err:
            MispApiHandler(helper, config)

    assert "boom" in str(err.value)
    assert err.value.__cause__ is cause


# --- test_connection ---------------------------------------------------------


def test_connection_failure_still_returns_false(api_handler):
    # MagicMock gives each instance its own class, so this stays on this mock
    type(api_handler.misp).version = PropertyMock(side_effect=RuntimeError("boom"))

    assert api_handler.test_connection() is False


# --- _publish_event ----------------------------------------------------------


def test_create_event_raises_when_the_publication_fails(api_handler, config):
    config.misp.publish_on_create = True
    cause = RuntimeError("publish refused")
    api_handler.misp.add_event.return_value = _created_event_response()
    api_handler.misp.publish.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event({"info": "Test container"})

    assert "publish refused" in str(err.value)
    # The publication error is the first recorded step, chained from the cause
    assert isinstance(err.value.__cause__, MispApiHandlerError)
    assert err.value.__cause__.__cause__ is cause
    # The event is saved in MISP: it is attached to the error
    assert err.value.event["uuid"] == EVENT_UUID
    api_handler.misp.add_event.assert_called_once()


def test_update_event_raises_when_the_publication_fails(api_handler, config):
    config.misp.publish_on_update = True
    cause = RuntimeError("publish refused")
    api_handler.misp.get_event.return_value = _existing_event()
    api_handler.misp.update_event.return_value = _created_event_response()
    api_handler.misp.publish.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    assert "publish refused" in str(err.value)
    assert isinstance(err.value.__cause__, MispApiHandlerError)
    assert err.value.__cause__.__cause__ is cause
    assert err.value.event["uuid"] == EVENT_UUID


PUBLISH_REFUSED = {
    "errors": (403, {"name": "You do not have permission to publish"}),
}


def test_create_event_raises_when_misp_refuses_the_publication(api_handler, config):
    config.misp.publish_on_create = True
    api_handler.misp.add_event.return_value = _created_event_response()
    api_handler.misp.publish.return_value = PUBLISH_REFUSED

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event({"info": "Test container"})

    assert "Failed to publish MISP event" in str(err.value)
    assert "You do not have permission to publish" in str(err.value)
    assert err.value.event["uuid"] == EVENT_UUID
    # A refused publication is not logged as a success
    for call in api_handler.helper.connector_logger.info.call_args_list:
        assert call.args[0] != "Successfully published MISP event"


def test_update_event_raises_when_misp_refuses_the_publication(api_handler, config):
    config.misp.publish_on_update = True
    api_handler.misp.get_event.return_value = _existing_event()
    api_handler.misp.update_event.return_value = _created_event_response()
    api_handler.misp.publish.return_value = PUBLISH_REFUSED

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    assert "Failed to publish MISP event" in str(err.value)
    assert "You do not have permission to publish" in str(err.value)
    assert err.value.event["uuid"] == EVENT_UUID
    for call in api_handler.helper.connector_logger.info.call_args_list:
        assert call.args[0] != "Successfully published MISP event"


def test_create_event_logs_an_accepted_publication(api_handler, config):
    config.misp.publish_on_create = True
    api_handler.misp.add_event.return_value = _created_event_response()
    api_handler.misp.publish.return_value = {"saved": True, "success": True}

    result = api_handler.create_event({"info": "Test container"})

    assert result["uuid"] == EVENT_UUID
    messages = [
        call.args[0] for call in api_handler.helper.connector_logger.info.call_args_list
    ]
    assert "Successfully published MISP event" in messages


def test_create_event_does_not_publish_when_disabled(api_handler):
    api_handler.misp.add_event.return_value = _created_event_response()

    result = api_handler.create_event({"info": "Test container"})

    assert result["uuid"] == EVENT_UUID
    api_handler.misp.publish.assert_not_called()


# --- create_event ------------------------------------------------------------


def test_create_event_raises_on_a_response_without_event(api_handler):
    api_handler.misp.add_event.return_value = ERRORS_RESPONSE

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event({"info": "Test container"})

    assert "Something went wrong" in str(err.value)


def test_create_event_raises_from_the_original_error(api_handler):
    cause = RuntimeError("add_event boom")
    api_handler.misp.add_event.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event({"info": "Test container"})

    assert "add_event boom" in str(err.value)
    assert err.value.__cause__ is cause


def test_create_event_does_not_wrap_an_error_twice(api_handler, config):
    config.misp.publish_on_create = True
    api_handler.misp.add_event.return_value = _created_event_response()
    api_handler.misp.publish.side_effect = RuntimeError("publish refused")

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event({"info": "Test container"})

    assert isinstance(err.value.__cause__.__cause__, RuntimeError)
    assert str(err.value).count("publish refused") == 1
    assert str(err.value).count("incomplete") == 1


# --- update_event ------------------------------------------------------------


def test_update_event_raises_on_a_response_without_event(api_handler):
    api_handler.misp.get_event.return_value = _existing_event()
    api_handler.misp.update_event.return_value = ERRORS_RESPONSE

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    assert "Something went wrong" in str(err.value)


def test_update_event_raises_from_the_original_error(api_handler):
    cause = RuntimeError("update_event boom")
    api_handler.misp.get_event.return_value = _existing_event()
    api_handler.misp.update_event.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    assert "update_event boom" in str(err.value)
    assert err.value.__cause__ is cause


def test_update_event_of_an_unknown_event_still_returns_none(api_handler):
    api_handler.misp.get_event.return_value = None

    result = api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    assert result is None
    api_handler.misp.update_event.assert_not_called()


def test_update_event_with_an_errors_response_is_a_not_found(api_handler, helper):
    api_handler.misp.get_event.return_value = ERRORS_RESPONSE

    result = api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    assert result is None
    api_handler.misp.update_event.assert_not_called()
    logger = helper.connector_logger
    logger.error.assert_not_called()
    logger.warning.assert_called_once()
    assert logger.warning.call_args[0][0] == "MISP event to update not found"
    meta = logger.warning.call_args[1]["meta"]
    assert meta["event_uuid"] == EVENT_UUID
    assert "Something went wrong" in meta["errors"]


# --- delete_event ------------------------------------------------------------


def test_delete_event_raises_from_the_original_error(api_handler):
    cause = RuntimeError("delete boom")
    api_handler.misp.delete_event.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.delete_event(EVENT_UUID)

    assert "delete boom" in str(err.value)
    assert err.value.__cause__ is cause


def test_delete_event_with_an_errors_response_still_returns_false(api_handler, helper):
    api_handler.misp.delete_event.return_value = ERRORS_RESPONSE

    assert api_handler.delete_event(EVENT_UUID) is False

    logger = helper.connector_logger
    logger.error.assert_not_called()
    logger.warning.assert_called_once()
    assert (
        logger.warning.call_args[0][0]
        == "MISP event to delete not found or already deleted"
    )
    meta = logger.warning.call_args[1]["meta"]
    assert meta["event_uuid"] == EVENT_UUID
    assert "Something went wrong" in meta["errors"]


def test_delete_event_success_returns_true(api_handler):
    api_handler.misp.delete_event.return_value = {"saved": True}

    assert api_handler.delete_event(EVENT_UUID) is True


# --- get_event_by_uuid -------------------------------------------------------


def test_get_event_by_uuid_raises_from_the_original_error(api_handler):
    cause = RuntimeError("get boom")
    api_handler.misp.get_event.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.get_event_by_uuid(EVENT_UUID)

    assert "get boom" in str(err.value)
    assert err.value.__cause__ is cause


def test_get_event_by_uuid_with_an_errors_response_still_returns_none(api_handler):
    api_handler.misp.get_event.return_value = ERRORS_RESPONSE

    assert api_handler.get_event_by_uuid(EVENT_UUID) is None


def test_get_event_by_uuid_returns_the_event(api_handler):
    api_handler.misp.get_event.return_value = _created_event_response()

    assert api_handler.get_event_by_uuid(EVENT_UUID)["uuid"] == EVENT_UUID


# --- search_events -----------------------------------------------------------


def test_search_events_raises_from_the_original_error(api_handler):
    cause = RuntimeError("search boom")
    api_handler.misp.search.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.search_events(value="example")

    assert "search boom" in str(err.value)
    assert err.value.__cause__ is cause


def test_search_events_returns_the_matching_events(api_handler):
    api_handler.misp.search.return_value = [{"Event": {"uuid": EVENT_UUID}}]

    assert api_handler.search_events(value="example") == [
        {"Event": {"uuid": EVENT_UUID}}
    ]


# --- Loops: keep going, raise once at the end --------------------------------
#
# A failed item is logged at WARNING and recorded, the other items and the
# publication still run, then one MispApiHandlerError is raised with the saved
# event attached.


def test_restore_failure_is_raised_at_the_end_after_the_publication(
    api_handler, config
):
    config.misp.publish_on_update = True
    cause = RuntimeError("restore boom")
    _prepare_update(api_handler, _existing_event_with(_existing_report(deleted=True)))
    api_handler.misp.direct_call.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, _event_data(REPORT_UUID))

    _assert_incomplete(err, 1)
    assert "restore boom" in str(err.value)
    assert err.value.__cause__.__cause__ is cause
    api_handler.misp.publish.assert_called_once()
    api_handler.misp.update_event_report.assert_not_called()
    api_handler.misp.add_event_report.assert_not_called()


def test_restore_can_be_called_without_a_collector(api_handler, helper):
    api_handler.misp.direct_call.side_effect = RuntimeError("restore boom")

    restored = api_handler._restore_event_report(_existing_report(deleted=True), {})

    assert restored is False
    helper.connector_logger.warning.assert_called_once()


def test_failing_report_does_not_stop_the_next_report(api_handler, helper, config):
    config.misp.publish_on_create = True
    cause = RuntimeError("add boom")
    api_handler.misp.add_event.return_value = _created_event_response()
    api_handler.misp.add_event_report.side_effect = [cause, REPORT_OK]

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event(_event_data(REPORT_UUID, OTHER_REPORT_UUID))

    _assert_incomplete(err, 1)
    assert "add boom" in str(err.value)
    assert err.value.__cause__.__cause__ is cause
    assert api_handler.misp.add_event_report.call_count == 2
    added = [c[0][1].uuid for c in api_handler.misp.add_event_report.call_args_list]
    assert added == [REPORT_UUID, OTHER_REPORT_UUID]
    api_handler.misp.publish.assert_called_once()
    helper.connector_logger.warning.assert_called_once()


def test_every_failing_report_is_counted(api_handler):
    api_handler.misp.add_event.return_value = _created_event_response()
    api_handler.misp.add_event_report.side_effect = RuntimeError("add boom")

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event(_event_data(REPORT_UUID, OTHER_REPORT_UUID))

    _assert_incomplete(err, 2)
    assert api_handler.misp.add_event_report.call_count == 2


@pytest.mark.parametrize("method", ["add_event_report", "update_event_report"])
def test_report_rejected_with_an_errors_response_is_raised_at_the_end(
    api_handler, helper, config, method
):
    config.misp.publish_on_update = True
    existing = [_existing_report()] if method == "update_event_report" else []
    event_data = _event_data(REPORT_UUID)
    if existing:
        event_data["EventReport"][0]["content"] = "New content"
    else:
        api_handler.misp.get_event_report.return_value = ERRORS_RESPONSE
    _prepare_update(api_handler, _existing_event_with(*existing))
    getattr(api_handler.misp, method).return_value = {
        "errors": ["Event report could not be saved"]
    }

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, event_data)

    _assert_incomplete(err, 1)
    assert "rejected the event report" in str(err.value)
    assert "Event report could not be saved" in str(err.value)
    api_handler.misp.publish.assert_called_once()
    helper.connector_logger.warning.assert_called_once()


def test_sync_event_reports_collects_the_errors_without_raising(api_handler):
    errors = []
    api_handler.misp.add_event_report.side_effect = [
        RuntimeError("add boom"),
        {"errors": ["rejected"]},
    ]

    synced = api_handler._sync_event_reports(
        "1",
        [_report_data(REPORT_UUID), _report_data(OTHER_REPORT_UUID)],
        errors=errors,
    )

    assert synced is False
    assert len(errors) == 2
    assert isinstance(errors[0].__cause__, RuntimeError)


def test_report_without_uuid_is_skipped_without_an_error(api_handler, helper):
    errors = []

    synced = api_handler._sync_event_reports(
        "1", [{"name": "n", "content": "c"}], [], errors=errors
    )

    assert synced is False
    assert errors == []
    helper.connector_logger.warning.assert_called_once()


def test_legacy_attribute_deletion_failure_is_raised_after_the_publication(
    api_handler, config
):
    config.misp.publish_on_update = True
    cause = RuntimeError("delete boom")
    _prepare_update(
        api_handler,
        _existing_event_with(_existing_report(), attributes=[_legacy_attribute()]),
    )
    api_handler.misp.delete_attribute.side_effect = cause

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, _event_data(REPORT_UUID))

    _assert_incomplete(err, 1)
    assert "delete boom" in str(err.value)
    assert err.value.__cause__.__cause__ is cause
    api_handler.misp.delete_attribute.assert_called_once()
    api_handler.misp.publish.assert_called_once()


def test_object_deletion_failure_does_not_stop_the_next_object(
    api_handler, helper, config
):
    config.misp.publish_on_update = True
    cause = RuntimeError("object boom")
    first, second = _object("first"), _object("second")
    event = _existing_event()
    event.add_object(first)
    event.add_object(second)
    _prepare_update(api_handler, event)
    api_handler.misp.delete_object.side_effect = [cause, {"message": "deleted"}]

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    _assert_incomplete(err, 1)
    assert "object boom" in str(err.value)
    assert err.value.__cause__.__cause__ is cause
    assert [c[0][0] for c in api_handler.misp.delete_object.call_args_list] == [
        first,
        second,
    ]
    # The event itself is still updated and published
    api_handler.misp.update_event.assert_called_once()
    api_handler.misp.publish.assert_called_once()
    helper.connector_logger.warning.assert_called_once()
    message = helper.connector_logger.warning.call_args[0][0]
    meta = helper.connector_logger.warning.call_args[1]["meta"]
    assert message == "Failed to delete MISP object"
    assert meta["object_uuid"] == first.uuid
    assert meta["error"] == "object boom"


def test_object_already_deleted_is_not_an_error(api_handler, helper):
    event = _existing_event()
    event.add_object(_object("gone"))
    _prepare_update(api_handler, event)
    api_handler.misp.delete_object.return_value = ERRORS_RESPONSE

    result = api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    assert result["uuid"] == EVENT_UUID
    helper.connector_logger.warning.assert_not_called()


def test_tag_removal_failure_does_not_stop_the_other_tags(api_handler, helper):
    cause = RuntimeError("untag boom")
    event = _existing_event()
    for tag_name in ("tlp:red", "report-type:malware", "keep"):
        event.add_tag(tag_name)
    _prepare_update(api_handler, event)
    api_handler.misp.untag.side_effect = [cause, None]

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(
            EVENT_UUID,
            {"info": "Test container"},
            tags_to_remove=["tlp:red", "report-type:malware"],
        )

    _assert_incomplete(err, 1)
    assert "untag boom" in str(err.value)
    assert err.value.__cause__.__cause__ is cause
    assert api_handler.misp.untag.call_count == 2
    api_handler.misp.update_event.assert_called_once()
    helper.connector_logger.warning.assert_called_once()
    message = helper.connector_logger.warning.call_args[0][0]
    meta = helper.connector_logger.warning.call_args[1]["meta"]
    assert message == "Failed to remove MISP event tag"
    assert meta["tag"] == "tlp:red"
    assert meta["error"] == "untag boom"


def test_publication_failure_is_combined_with_a_failed_item(api_handler, config):
    config.misp.publish_on_create = True
    report_cause = RuntimeError("add boom")
    api_handler.misp.add_event.return_value = _created_event_response()
    api_handler.misp.add_event_report.side_effect = report_cause
    api_handler.misp.publish.side_effect = RuntimeError("publish refused")

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.create_event(_event_data(REPORT_UUID))

    _assert_incomplete(err, 2)
    # The first recorded step (the report) is the cause, the publication follows
    assert err.value.__cause__.__cause__ is report_cause
    assert "add boom" in str(err.value)
    # The publication reason is not hidden behind the first error
    assert "publish refused" in str(err.value)
    api_handler.misp.publish.assert_called_once()


def test_update_publication_failure_is_combined_with_a_failed_item(api_handler, config):
    config.misp.publish_on_update = True
    event = _existing_event()
    event.add_object(_object("first"))
    _prepare_update(api_handler, event)
    api_handler.misp.delete_object.side_effect = RuntimeError("object boom")
    api_handler.misp.publish.side_effect = RuntimeError("publish refused")

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, {"info": "Test container"})

    _assert_incomplete(err, 2)
    assert "object boom" in str(err.value)
    assert "publish refused" in str(err.value)


def test_failing_lookup_and_failing_add_raise_an_error(api_handler, helper):
    _prepare_update(api_handler, _existing_event())
    api_handler.misp.get_event_report.side_effect = RuntimeError("lookup boom")
    api_handler.misp.add_event_report.side_effect = RuntimeError("add boom")

    with pytest.raises(MispApiHandlerError) as err:
        api_handler.update_event(EVENT_UUID, _event_data(REPORT_UUID))

    _assert_incomplete(err, 1)
    # The failed lookup only warns, the failed add is the recorded step
    assert "add boom" in str(err.value)
    assert "lookup boom" not in str(err.value)
    messages = [c[0][0] for c in helper.connector_logger.warning.call_args_list]
    assert messages == [
        "Failed to look up MISP event report",
        "Failed to sync MISP event report",
    ]


def test_failing_lookup_alone_does_not_raise(api_handler):
    _prepare_update(api_handler, _existing_event())
    api_handler.misp.get_event_report.side_effect = RuntimeError("lookup boom")
    api_handler.misp.add_event_report.return_value = REPORT_OK

    result = api_handler.update_event(EVENT_UUID, _event_data(REPORT_UUID))

    assert result["uuid"] == EVENT_UUID
    api_handler.misp.add_event_report.assert_called_once()


def test_successful_update_with_every_step_runs_without_error(api_handler, config):
    config.misp.publish_on_update = True
    event = _existing_event_with(
        _existing_report(deleted=True), attributes=[_legacy_attribute()]
    )
    event.add_object(_object("first"))
    event.add_tag("tlp:red")
    _prepare_update(api_handler, event)
    api_handler.misp.direct_call.return_value = {"saved": True, "success": True}
    api_handler.misp.delete_attribute.return_value = {"message": "deleted"}

    result = api_handler.update_event(
        EVENT_UUID, _event_data(REPORT_UUID), tags_to_remove=["tlp:red"]
    )

    assert result["uuid"] == EVENT_UUID
    api_handler.misp.delete_object.assert_called_once()
    api_handler.misp.untag.assert_called_once()
    api_handler.misp.delete_attribute.assert_called_once()
    api_handler.misp.publish.assert_called_once()
