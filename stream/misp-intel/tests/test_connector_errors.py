"""
Tests for the error handling of the connector (issue #8751).

Failures of the lower layers reach the connector as exceptions. They must
propagate up to the two top-level handlers (the stream callback and the worker
loop), which log one ERROR and keep running.
"""

import json
import sys
from unittest.mock import MagicMock, patch

import pytest
from misp_intel_connector.api_handler import MispApiHandlerError
from misp_intel_connector.connector import MispIntelConnector

CONTAINER_ID = "container-uuid"
BUNDLE = {"type": "bundle", "objects": []}
EVENT_DATA = {"info": "test", "uuid": CONTAINER_ID}
MARKING_ID = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed"


def _container_data(external_references=None):
    data = {
        "type": "report",
        "id": f"report--{CONTAINER_ID}",
        "extensions": {
            "extension-definition--ea279b3e-5c71-4632-ac08-831c66a786ba": {
                "id": CONTAINER_ID,
                "type": "Report",
            }
        },
    }
    if external_references is not None:
        data["external_references"] = external_references
    return data


def _make_connector(detect_round_trip=False):
    config = MagicMock()
    config.misp.url = "https://misp.example.com"
    config.misp.detect_round_trip = detect_round_trip
    config.misp.hard_delete = True
    config.misp.get_marking_types_allowlist.return_value = {"TLP", "PAP"}
    with patch(
        "misp_intel_connector.connector.OpenCTIConnectorHelper"
    ) as mock_helper_cls, patch(
        "misp_intel_connector.connector.MispApiHandler"
    ) as mock_api_cls:
        mock_helper = MagicMock()
        mock_helper.get_attribute_in_extension.return_value = CONTAINER_ID
        mock_helper_cls.return_value = mock_helper
        mock_api = MagicMock()
        mock_api.test_connection.return_value = True
        mock_api_cls.return_value = mock_api
        return MispIntelConnector(config)


@pytest.fixture
def connector():
    return _make_connector()


@pytest.fixture
def round_trip_connector():
    return _make_connector(detect_round_trip=True)


def _meta(call):
    """Meta dict of a logger call, whether passed by keyword or position."""
    if "meta" in call.kwargs:
        return call.kwargs["meta"]
    return call.args[1]


def _stream_message(event, data):
    msg = MagicMock()
    msg.event = event
    msg.id = "1-0"
    msg.data = json.dumps({"data": data})
    return msg


def _run_worker(connector, items):
    """Run the worker until it has called task_done() for every item."""
    remaining = {"count": len(items)}
    original_task_done = connector.work_queue.task_done
    task_done_calls = []

    def task_done():
        original_task_done()
        task_done_calls.append(1)
        remaining["count"] -= 1
        if remaining["count"] <= 0:
            connector.stop_worker.set()

    connector.work_queue.task_done = task_done
    for item in items:
        connector.work_queue.put_nowait(item)
    connector._worker_process_queue()
    return len(task_done_calls)


# ──────────────────────────────────────────────────────
# Top-level handlers
# ──────────────────────────────────────────────────────


def test_delete_failure_is_logged_once_and_does_not_raise(connector):
    connector.helper.api.stix_domain_object.read.return_value = None
    connector.api.delete_event.side_effect = MispApiHandlerError(
        "Event deletion failed: boom"
    )

    connector._process_message(_stream_message("delete", _container_data()))

    connector.api.delete_event.assert_called_once()
    logger = connector.helper.connector_logger
    assert logger.error.call_count == 1
    meta = _meta(logger.error.call_args)
    assert meta["container_id"] == CONTAINER_ID
    assert meta["event_type"] == "delete"
    assert "boom" in meta["error"]


def test_process_message_failure_before_parsing_does_not_raise(connector):
    msg = _stream_message("create", _container_data())
    connector.helper.get_attribute_in_extension.side_effect = RuntimeError("no id")

    connector._process_message(msg)

    logger = connector.helper.connector_logger
    assert logger.error.call_count == 1
    assert "no id" in _meta(logger.error.call_args)["error"]


def test_worker_survives_a_failing_create(connector):
    connector._resolve_container_references = MagicMock(return_value=BUNDLE)
    connector.api.create_event.side_effect = [
        MispApiHandlerError("MISP event creation failed: boom"),
        {"id": "99", "uuid": CONTAINER_ID},
    ]
    connector.helper.api.external_reference.create.return_value = {"id": "ext-ref"}
    items = [
        ("create", _container_data(), "first-container"),
        ("create", _container_data(), "second-container"),
    ]

    with patch(
        "misp_intel_connector.connector.convert_stix_bundle_to_misp_event",
        return_value=EVENT_DATA,
    ):
        task_done_count = _run_worker(connector, items)

    assert connector.api.create_event.call_count == 2
    assert task_done_count == 2
    logger = connector.helper.connector_logger
    assert logger.error.call_count == 1
    meta = _meta(logger.error.call_args)
    assert meta["container_id"] == "first-container"
    assert meta["event_type"] == "create"
    assert "boom" in meta["error"]
    connector.helper.api.stix_domain_object.add_external_reference.assert_called_once()


def test_worker_ignores_task_done_value_error_in_the_handler(connector):
    connector._create_misp_event = MagicMock(side_effect=RuntimeError("boom"))
    original_task_done = connector.work_queue.task_done
    calls = []

    def task_done():
        calls.append(1)
        original_task_done()
        connector.stop_worker.set()
        raise ValueError("task_done() called too many times")

    connector.work_queue.task_done = task_done
    connector.work_queue.put_nowait(("create", _container_data(), CONTAINER_ID))

    connector._worker_process_queue()

    # Called once by the handler, whose ValueError did not stop the worker
    assert len(calls) == 1
    assert connector.helper.connector_logger.error.call_count == 1


# ──────────────────────────────────────────────────────
# 144: _resolve_container_references
# ──────────────────────────────────────────────────────


def test_resolve_container_references_propagates_api_failure(connector):
    get_bundle = connector.helper.api.stix2.get_stix_bundle_or_object_from_entity_id
    get_bundle.side_effect = RuntimeError("opencti down")

    with pytest.raises(RuntimeError, match="opencti down"):
        connector._resolve_container_references(_container_data())


def test_create_propagates_resolve_failure(connector):
    get_bundle = connector.helper.api.stix2.get_stix_bundle_or_object_from_entity_id
    get_bundle.side_effect = RuntimeError("opencti down")

    with pytest.raises(RuntimeError, match="opencti down"):
        connector._create_misp_event(_container_data())

    connector.api.create_event.assert_not_called()


def test_resolve_container_references_unsupported_type_returns_none(connector):
    data = _container_data()
    data["type"] = "indicator"

    with patch(
        "misp_intel_connector.connector.get_container_type", return_value="indicator"
    ):
        assert connector._resolve_container_references(data) is None

    logger = connector.helper.connector_logger
    logger.error.assert_not_called()
    assert logger.warning.call_count == 1


# ──────────────────────────────────────────────────────
# 224: _find_existing_misp_event_uuid
# ──────────────────────────────────────────────────────


def test_failing_misp_lookup_does_not_create_a_duplicate(round_trip_connector):
    connector = round_trip_connector
    connector.api.get_event_by_uuid.side_effect = MispApiHandlerError(
        "Event lookup failed: boom"
    )
    container = _container_data(
        external_references=[{"source_name": "misp", "external_id": "misp-uuid"}]
    )

    with pytest.raises(MispApiHandlerError, match="boom"):
        connector._create_misp_event(container)

    connector.api.create_event.assert_not_called()


def test_find_existing_misp_event_uuid_propagates_lookup_failure(round_trip_connector):
    connector = round_trip_connector
    connector.api.get_event_by_uuid.side_effect = RuntimeError("boom")
    container = _container_data(
        external_references=[{"source_name": "misp", "external_id": "misp-uuid"}]
    )

    with pytest.raises(RuntimeError, match="boom"):
        connector._find_existing_misp_event_uuid(container)


# ──────────────────────────────────────────────────────
# 320: _create_misp_event
# ──────────────────────────────────────────────────────


def test_create_propagates_misp_failure(connector):
    connector._resolve_container_references = MagicMock(return_value=BUNDLE)
    error = MispApiHandlerError("MISP event creation failed: boom")
    connector.api.create_event.side_effect = error

    with patch(
        "misp_intel_connector.connector.convert_stix_bundle_to_misp_event",
        return_value=EVENT_DATA,
    ):
        with pytest.raises(MispApiHandlerError) as exc_info:
            connector._create_misp_event(_container_data())

    assert exc_info.value is error
    connector.helper.api.external_reference.create.assert_not_called()


def test_partial_create_adds_external_reference_then_raises(connector):
    connector._resolve_container_references = MagicMock(return_value=BUNDLE)
    saved_event = {"id": "99", "uuid": CONTAINER_ID}
    connector.api.create_event.side_effect = MispApiHandlerError(
        "MISP event creation incomplete: 1 step(s) failed: publish failed",
        event=saved_event,
    )
    connector.helper.api.external_reference.create.return_value = {"id": "ext-ref"}

    with patch(
        "misp_intel_connector.connector.convert_stix_bundle_to_misp_event",
        return_value=EVENT_DATA,
    ):
        with pytest.raises(MispApiHandlerError, match="incomplete"):
            connector._create_misp_event(_container_data())

    connector.helper.api.external_reference.create.assert_called_once_with(
        source_name="MISP",
        external_id=CONTAINER_ID,
        url="https://misp.example.com/events/view/99",
        description="MISP Event: test",
    )
    domain_object = connector.helper.api.stix_domain_object
    domain_object.add_external_reference.assert_called_once_with(
        id=CONTAINER_ID, external_reference_id="ext-ref"
    )


def test_partial_create_raises_the_original_error_if_the_link_fails(connector):
    connector._resolve_container_references = MagicMock(return_value=BUNDLE)
    error = MispApiHandlerError(
        "MISP event creation incomplete: 1 step(s) failed: publish failed",
        event={"id": "99", "uuid": CONTAINER_ID},
    )
    connector.api.create_event.side_effect = error
    connector.helper.api.external_reference.create.side_effect = RuntimeError("link")

    with patch(
        "misp_intel_connector.connector.convert_stix_bundle_to_misp_event",
        return_value=EVENT_DATA,
    ):
        with pytest.raises(MispApiHandlerError) as exc_info:
            connector._create_misp_event(_container_data())

    assert exc_info.value is error
    warning_meta = _meta(connector.helper.connector_logger.warning.call_args)
    assert warning_meta["error"] == "link"


def test_successful_create_adds_external_reference(connector):
    connector._resolve_container_references = MagicMock(return_value=BUNDLE)
    saved_event = {"id": "99", "uuid": CONTAINER_ID}
    connector.api.create_event.return_value = saved_event
    connector.helper.api.external_reference.create.return_value = {"id": "ext-ref"}

    with patch(
        "misp_intel_connector.connector.convert_stix_bundle_to_misp_event",
        return_value=EVENT_DATA,
    ):
        result = connector._create_misp_event(_container_data())

    assert result == saved_event
    connector.helper.api.stix_domain_object.add_external_reference.assert_called_once()
    logger = connector.helper.connector_logger
    logger.error.assert_not_called()
    logger.info.assert_any_call(
        "Added MISP external reference to container",
        meta={
            "container_id": CONTAINER_ID,
            "misp_url": "https://misp.example.com/events/view/99",
        },
    )


# ──────────────────────────────────────────────────────
# 374: _update_misp_event
# ──────────────────────────────────────────────────────


def test_update_propagates_misp_failure(connector):
    connector._resolve_container_references = MagicMock(return_value=BUNDLE)
    connector.api.update_event.side_effect = MispApiHandlerError(
        "MISP event update failed: boom"
    )

    with patch(
        "misp_intel_connector.connector.convert_stix_bundle_to_misp_event",
        return_value=EVENT_DATA,
    ):
        with pytest.raises(MispApiHandlerError, match="boom"):
            connector._update_misp_event(_container_data(), CONTAINER_ID)


# ──────────────────────────────────────────────────────
# 397: _resolve_removed_event_tags
# ──────────────────────────────────────────────────────


def test_unreadable_removed_marking_is_collected(connector):
    err = RuntimeError("read failed")
    connector.helper.api.marking_definition.read.side_effect = err
    errors = []

    tags = connector._resolve_removed_event_tags(
        {"object_marking_refs": [MARKING_ID], "report_types": ["malware"]}, errors
    )

    assert tags == ["report-type:malware"]
    assert errors == [err]
    logger = connector.helper.connector_logger
    assert logger.warning.call_count == 1
    assert _meta(logger.warning.call_args)["marking_id"] == MARKING_ID


def test_missing_removed_marking_is_a_silent_skip(connector):
    connector.helper.api.marking_definition.read.return_value = None
    errors = []

    tags = connector._resolve_removed_event_tags(
        {"object_marking_refs": [MARKING_ID]}, errors
    )

    assert tags == []
    assert errors == []
    connector.helper.connector_logger.warning.assert_not_called()


def test_unreadable_marking_still_updates_then_raises(connector):
    err = RuntimeError("read failed")
    connector.helper.api.marking_definition.read.side_effect = err
    connector.api.get_event_by_uuid.return_value = {"uuid": CONTAINER_ID}
    connector._update_misp_event = MagicMock(return_value=True)
    data = _container_data()
    items = [
        (
            "update",
            data,
            CONTAINER_ID,
            {"object_marking_refs": [MARKING_ID], "report_types": ["malware"]},
        )
    ]

    task_done_count = _run_worker(connector, items)

    # The update ran, without the tag of the unreadable marking
    connector._update_misp_event.assert_called_once_with(
        data, CONTAINER_ID, ["report-type:malware"]
    )
    assert task_done_count == 1
    logger = connector.helper.connector_logger
    assert logger.error.call_count == 1
    meta = _meta(logger.error.call_args)
    assert meta["event_type"] == "update"
    assert meta["container_id"] == CONTAINER_ID
    assert "read failed" in meta["error"]


def test_worker_update_lookup_failure_is_logged_and_does_not_create(connector):
    connector.api.get_event_by_uuid.side_effect = MispApiHandlerError(
        "Event retrieval failed: boom"
    )
    connector._update_misp_event = MagicMock()
    connector._create_misp_event = MagicMock()
    items = [
        ("update", _container_data(), CONTAINER_ID),
        ("update", _container_data(), "second-container"),
    ]

    task_done_count = _run_worker(connector, items)

    # The failed lookup no longer falls back to a creation
    connector._create_misp_event.assert_not_called()
    connector._update_misp_event.assert_not_called()
    # The worker went on with the next item
    assert connector.api.get_event_by_uuid.call_count == 2
    assert task_done_count == 2
    logger = connector.helper.connector_logger
    assert logger.error.call_count == 2
    meta = _meta(logger.error.call_args_list[0])
    assert meta["container_id"] == CONTAINER_ID
    assert meta["event_type"] == "update"
    assert "boom" in meta["error"]


def test_unreadable_marking_error_is_chained(connector):
    err = RuntimeError("read failed")
    connector.helper.api.marking_definition.read.side_effect = err
    connector.api.get_event_by_uuid.return_value = {"uuid": CONTAINER_ID}
    connector._update_misp_event = MagicMock(return_value=True)
    captured = []
    original_error = connector.helper.connector_logger.error

    def capture_error(*args, **kwargs):
        # Called from the handler: the exception being handled is the raised one
        captured.append(sys.exc_info()[1])
        return original_error(*args, **kwargs)

    connector.helper.connector_logger.error = capture_error
    removed = {"object_marking_refs": [MARKING_ID]}

    _run_worker(connector, [("update", _container_data(), CONTAINER_ID, removed)])

    assert len(captured) == 1
    assert isinstance(captured[0], MispApiHandlerError)
    assert captured[0].__cause__ is err
    assert "read failed" in str(captured[0])


# ──────────────────────────────────────────────────────
# 474: _delete_misp_event, container read
# ──────────────────────────────────────────────────────


def test_delete_goes_on_when_the_container_cannot_be_read(connector):
    connector.helper.api.stix_domain_object.read.side_effect = RuntimeError(
        "container read failed"
    )
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    connector.api.delete_event.assert_called_once_with(CONTAINER_ID, hard=True)
    logger = connector.helper.connector_logger
    logger.error.assert_not_called()
    assert logger.warning.call_count == 1
    meta = _meta(logger.warning.call_args)
    assert meta["container_id"] == CONTAINER_ID
    assert "container read failed" in meta["error"]
    assert (
        logger.warning.call_args.args[0]
        == "[DELETE] Could not read the container, assuming it was deleted"
    )


OWN_MISP_REFERENCE = {
    "id": "ext-ref",
    "source_name": "MISP",
    "external_id": CONTAINER_ID,
    "url": "https://misp.example.com/events/view/1",
}
FOREIGN_MISP_REFERENCE = {
    "id": "foreign-ref",
    "source_name": "MISP",
    "external_id": "other-misp-event-uuid",
    "url": "https://misp.example.com/events/view/other-misp-event-uuid",
}
# The same container exported to another MISP instance by another connector
OTHER_INSTANCE_MISP_REFERENCE = {
    "id": "other-instance-ref",
    "source_name": "MISP",
    "external_id": CONTAINER_ID,
    "url": "https://other-misp.example.com/events/view/7",
}


def _container_with_misp_reference():
    # Shape returned by pycti's stix_domain_object.read(): a flat list of nodes
    return {
        "id": CONTAINER_ID,
        "externalReferences": [dict(OWN_MISP_REFERENCE)],
    }


def test_delete_removes_the_external_reference_of_an_existing_container(connector):
    connector.helper.api.stix_domain_object.read.return_value = (
        _container_with_misp_reference()
    )
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    domain_object = connector.helper.api.stix_domain_object
    domain_object.remove_external_reference.assert_called_once_with(
        id=CONTAINER_ID, external_reference_id="ext-ref"
    )
    connector.api.delete_event.assert_called_once_with(CONTAINER_ID, hard=True)
    logger = connector.helper.connector_logger
    logger.warning.assert_not_called()
    logger.error.assert_not_called()


def test_delete_removes_the_external_reference_in_edges_format(connector):
    connector.helper.api.stix_domain_object.read.return_value = {
        "id": CONTAINER_ID,
        "externalReferences": {"edges": [{"node": dict(OWN_MISP_REFERENCE)}]},
    }
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    domain_object = connector.helper.api.stix_domain_object
    domain_object.remove_external_reference.assert_called_once_with(
        id=CONTAINER_ID, external_reference_id="ext-ref"
    )
    connector.helper.connector_logger.warning.assert_not_called()


def test_delete_only_removes_its_own_misp_reference(connector):
    connector.helper.api.stix_domain_object.read.return_value = {
        "id": CONTAINER_ID,
        "externalReferences": [
            dict(FOREIGN_MISP_REFERENCE),
            dict(OWN_MISP_REFERENCE),
        ],
    }
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    domain_object = connector.helper.api.stix_domain_object
    domain_object.remove_external_reference.assert_called_once_with(
        id=CONTAINER_ID, external_reference_id="ext-ref"
    )
    connector.helper.connector_logger.warning.assert_not_called()


def test_delete_leaves_a_foreign_misp_reference_alone(connector):
    connector.helper.api.stix_domain_object.read.return_value = {
        "id": CONTAINER_ID,
        "externalReferences": [dict(FOREIGN_MISP_REFERENCE)],
    }
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    domain_object = connector.helper.api.stix_domain_object
    domain_object.remove_external_reference.assert_not_called()
    connector.api.delete_event.assert_called_once_with(CONTAINER_ID, hard=True)
    connector.helper.connector_logger.warning.assert_not_called()
    connector.helper.connector_logger.error.assert_not_called()


def test_delete_skips_the_reference_of_another_misp_instance(connector):
    connector.helper.api.stix_domain_object.read.return_value = {
        "id": CONTAINER_ID,
        "externalReferences": [
            dict(OTHER_INSTANCE_MISP_REFERENCE),
            dict(OWN_MISP_REFERENCE),
        ],
    }
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    domain_object = connector.helper.api.stix_domain_object
    domain_object.remove_external_reference.assert_called_once_with(
        id=CONTAINER_ID, external_reference_id="ext-ref"
    )


@pytest.mark.parametrize(
    "reference",
    [
        OTHER_INSTANCE_MISP_REFERENCE,
        {**OWN_MISP_REFERENCE, "source_name": "misp-import"},
        {**OWN_MISP_REFERENCE, "url": None},
    ],
    ids=["other-instance", "other-source-name", "no-url"],
)
def test_delete_leaves_a_reference_not_created_by_this_connector(connector, reference):
    connector.helper.api.stix_domain_object.read.return_value = {
        "id": CONTAINER_ID,
        "externalReferences": [dict(reference)],
    }
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    domain_object = connector.helper.api.stix_domain_object
    domain_object.remove_external_reference.assert_not_called()
    connector.api.delete_event.assert_called_once_with(CONTAINER_ID, hard=True)


@pytest.mark.parametrize("ext_refs", [None, [], {"edges": []}])
def test_delete_without_external_references_removes_nothing(connector, ext_refs):
    connector.helper.api.stix_domain_object.read.return_value = {
        "id": CONTAINER_ID,
        "externalReferences": ext_refs,
    }
    connector.api.delete_event.return_value = True

    assert connector._delete_misp_event(CONTAINER_ID) is True

    domain_object = connector.helper.api.stix_domain_object
    domain_object.remove_external_reference.assert_not_called()
    connector.helper.connector_logger.warning.assert_not_called()


def test_failing_reference_removal_deletes_the_event_then_raises(connector):
    cause = RuntimeError("remove failed")
    domain_object = connector.helper.api.stix_domain_object
    domain_object.read.return_value = _container_with_misp_reference()
    domain_object.remove_external_reference.side_effect = cause
    connector.api.delete_event.return_value = True

    with pytest.raises(MispApiHandlerError, match="remove failed") as exc_info:
        connector._delete_misp_event(CONTAINER_ID)

    assert exc_info.value.__cause__ is cause
    assert str(exc_info.value) == (
        "MISP event deleted but removing its external reference from the "
        "container failed: remove failed"
    )
    # The MISP event is deleted before the error is raised
    connector.api.delete_event.assert_called_once_with(CONTAINER_ID, hard=True)
    logger = connector.helper.connector_logger
    logger.error.assert_not_called()
    meta = _meta(logger.warning.call_args)
    assert meta["container_id"] == CONTAINER_ID
    assert "remove failed" in meta["error"]


def test_failing_reference_removal_still_raises_when_misp_did_not_delete(connector):
    cause = RuntimeError("remove failed")
    domain_object = connector.helper.api.stix_domain_object
    domain_object.read.return_value = _container_with_misp_reference()
    domain_object.remove_external_reference.side_effect = cause
    connector.api.delete_event.return_value = False

    with pytest.raises(MispApiHandlerError) as exc_info:
        connector._delete_misp_event(CONTAINER_ID)

    assert exc_info.value.__cause__ is cause
    assert str(exc_info.value) == (
        "MISP event not deleted (not found, already deleted or refused) and "
        "removing its external reference from the container failed: remove failed"
    )
    connector.api.delete_event.assert_called_once()


def test_misp_delete_failure_wins_over_a_failing_reference_removal(connector):
    domain_object = connector.helper.api.stix_domain_object
    domain_object.read.return_value = _container_with_misp_reference()
    domain_object.remove_external_reference.side_effect = RuntimeError("remove failed")
    connector.api.delete_event.side_effect = MispApiHandlerError(
        "Event deletion failed: boom"
    )

    with pytest.raises(MispApiHandlerError, match="boom"):
        connector._delete_misp_event(CONTAINER_ID)

    connector.api.delete_event.assert_called_once()
    # The failed removal is still logged
    logger = connector.helper.connector_logger
    meta = _meta(logger.warning.call_args)
    assert meta["container_id"] == CONTAINER_ID
    assert "remove failed" in meta["error"]


# ──────────────────────────────────────────────────────
# 508: _delete_misp_event
# ──────────────────────────────────────────────────────


def test_delete_propagates_misp_failure(connector):
    connector.helper.api.stix_domain_object.read.return_value = None
    connector.api.delete_event.side_effect = MispApiHandlerError(
        "Event deletion failed: boom"
    )

    with pytest.raises(MispApiHandlerError, match="boom"):
        connector._delete_misp_event(CONTAINER_ID)


def test_delete_returns_false_when_misp_did_not_delete(connector):
    connector.helper.api.stix_domain_object.read.return_value = None
    connector.api.delete_event.return_value = False

    assert connector._delete_misp_event(CONTAINER_ID) is False

    logger = connector.helper.connector_logger
    logger.error.assert_not_called()
    assert logger.warning.call_count == 1
