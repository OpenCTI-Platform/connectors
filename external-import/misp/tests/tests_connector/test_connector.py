import logging
import time
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
from typing import Any
from unittest.mock import MagicMock, create_autospec, patch

import pycti
import pytest
import stix2
from api_client.models import EventRestSearchListItem
from connector import ConnectorSettings, Misp
from connector.connector import ProcessingOutcome
from connectors_sdk import (
    DataConversionError,
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    UnknownError,
)
from datasize import DataSize
from exceptions import MispWorkProcessingError
from freezegun import freeze_time
from pycti import OpenCTIConnectorHelper
from pycti.connector.opencti_connector_helper import ConnectorInfo
from pycti.utils.opencti_logger import logger

minimal_config_dict = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {},
    "misp": {
        "url": "http://test.com",
        "key": "test-api-key",
    },
}


def fake_misp_connector(config_dict: dict) -> Misp:
    class StubConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(config_dict)

    settings = StubConnectorSettings()
    helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
    helper.connector_logger = logging.getLogger("misp")

    return Misp(config=settings, helper=helper)


def _make_identity(name: str, description: str | None = None) -> stix2.Identity:
    return stix2.Identity(
        id=pycti.Identity.generate_id(name=name, identity_class="organization"),
        name=name,
        identity_class="organization",
        description=description,
    )


def test_get_event_datetime_with_timestamp(mock_opencti_connector_helper, mock_py_misp):
    """
    Test that _get_event_datetime correctly parses a UNIX timestamp when datetime_attribute is 'timestamp'.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"

    connector = fake_misp_connector(config_dict)

    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "timestamp": str(
                    int(datetime(2026, 1, 30, tzinfo=timezone.utc).timestamp())
                )
            }
        }
    )
    event_datetime = connector._get_event_datetime(event)
    assert (
        event_datetime.year == 2026
        and event_datetime.month == 1
        and event_datetime.day == 30
        and event_datetime.tzinfo == timezone.utc
    )


def test_get_event_datetime_with_publish_timestamp(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that _get_event_datetime correctly parses a UNIX timestamp when datetime_attribute is 'publish_timestamp'.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"

    connector = fake_misp_connector(config_dict)

    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "publish_timestamp": str(
                    int(datetime(2026, 1, 30, tzinfo=timezone.utc).timestamp())
                )
            }
        }
    )
    event_datetime = connector._get_event_datetime(event)
    assert (
        event_datetime.year == 2026
        and event_datetime.month == 1
        and event_datetime.day == 30
        and event_datetime.tzinfo == timezone.utc
    )


def test_get_event_datetime_with_sighting_timestamp(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that _get_event_datetime correctly parses a UNIX timestamp when datetime_attribute is 'sighting_timestamp'.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "sighting_timestamp"

    connector = fake_misp_connector(config_dict)

    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "sighting_timestamp": str(
                    int(datetime(2026, 1, 30, tzinfo=timezone.utc).timestamp())
                )
            }
        }
    )
    event_datetime = connector._get_event_datetime(event)
    assert (
        event_datetime.year == 2026
        and event_datetime.month == 1
        and event_datetime.day == 30
        and event_datetime.tzinfo == timezone.utc
    )


def test_get_event_datetime_with_date(mock_opencti_connector_helper, mock_py_misp):
    """
    Test that _get_event_datetime correctly parses an ISO date string when datetime_attribute is 'date'.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "date"

    connector = fake_misp_connector(config_dict)

    event = EventRestSearchListItem.model_validate(
        {"Event": {"date": date(2026, 1, 30).isoformat()}}
    )
    event_datetime = connector._get_event_datetime(event)
    assert (
        event_datetime.year == 2026
        and event_datetime.month == 1
        and event_datetime.day == 30
    )


def test_get_event_datetime_with_invalid_attribute(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that _get_event_datetime raises ValueError when datetime_attribute is not supported.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)

    connector = fake_misp_connector(config_dict)

    with patch.object(connector, "config") as mock_invalid_config:
        mock_invalid_config.misp.datetime_attribute = "invalid"

        event = EventRestSearchListItem.model_validate({"Event": {"invalid": "foo"}})
        try:
            connector._get_event_datetime(event)
        except ValueError as error:
            assert "MISP_DATETIME_ATTRIBUTE" in str(error) or "must be either" in str(
                error
            )
        else:
            assert False, "Expected ValueError for invalid datetime_attribute"


def test_connector_validate_event_with_owner_org_in_import_owner_orgs_list(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector validates an event when its owner org is in the list of allowed orgs.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_owner_orgs"] = ["Test Org"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "Org": {"name": "Test Org"}}}
    )

    assert connector._validate_event(event) is True


def test_connector_does_not_validate_event_with_owner_org_not_in_import_owner_orgs_list(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector doesn't validate an event when its owner org is not in the list of allowed orgs.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_owner_orgs"] = ["Test Org"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "Org": {"name": "Another Org"}}}
    )

    assert connector._validate_event(event) is False


def test_connector_validates_event_when_no_import_owner_orgs_list(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector validates an event when no allowed owner orgs are configured.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "Org": {"name": "Any Org"}}}
    )

    assert connector._validate_event(event) is True


def test_connector_validates_event_with_owner_org_not_in_import_owner_orgs_not_list(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector validates an event when its owner org is not in the list of excluded orgs.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_owner_orgs_not"] = ["Excluded Org"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "Org": {"name": "Allowed Org"}}}
    )

    assert connector._validate_event(event) is True


def test_connector_does_not_validate_event_with_owner_org_in_import_owner_orgs_not_list(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector doesn't validate an event when its owner org is in the list of excluded orgs.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_owner_orgs_not"] = ["Excluded Org"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "Org": {"name": "Excluded Org"}}}
    )

    assert connector._validate_event(event) is False


def test_connector_validates_event_when_no_import_owner_orgs_not_list(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector validates an event when no excluded owner orgs are configured.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "Org": {"name": "Any Org"}}}
    )

    assert connector._validate_event(event) is True


def test_connector_validates_event_with_distribution_in_import_distribution_levels(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector validates an event when its distribution level is in the list of allowed levels.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """

    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_distribution_levels"] = ["2"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "distribution": 2}}
    )

    assert connector._validate_event(event) is True


def test_connector_does_not_validate_event_with_distribution_not_in_import_distribution_levels(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector doesn't validate an event when its distribution level is not in the list of allowed levels.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_distribution_levels"] = ["0", "1"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "distribution": 2}}
    )

    assert connector._validate_event(event) is False


def test_connector_validates_event_with_threat_level_in_import_threat_levels(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector validates an event when its threat level is in the list of allowed levels.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_threat_levels"] = ["3"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "threat_level_id": 3}}
    )

    assert connector._validate_event(event) is True


def test_connector_does_not_validate_event_with_threat_level_not_in_import_threat_levels(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector doesn't validate an event when its threat level is not in the list of allowed levels.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to avoid any external calls to MISP API
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_threat_levels"] = ["1", "2"]

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "threat_level_id": 3}}
    )

    assert connector._validate_event(event) is False


def test_connector_validates_event_when_import_only_published_and_event_published(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector validates an event when "import_only_published" is True and the event is published.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_only_published"] = True

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "published": True}}
    )

    assert connector._validate_event(event) is True


def test_connector_does_not_validate_event_when_import_only_published_and_event_not_published(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that the connector doesn't validate an event when "import_only_published" is True and the event is not published.

    :param mock_opencti_connector_helper: `OpenCTIConnectorHelper` is mocked during this test to avoid any external calls to OpenCTI API
    :param mock_py_misp: `PyMISP` is mocked during this test to
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["import_only_published"] = True

    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "42", "published": False}}
    )

    assert connector._validate_event(event) is False


def test_connector_validates_event_not_yet_processed_by_creation_date(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "date"

    connector = fake_misp_connector(config_dict)

    with patch.object(connector, "work_manager") as mock_work_manager:
        mock_work_manager.get_state.return_value = {
            "current_event_id": "1",
            "remaining_objects_count": 0,
        }
        event = EventRestSearchListItem.model_validate(
            {
                "Event": {
                    "id": "42",
                    "date": "2026-01-01",
                }
            }
        )
        assert connector._validate_event(event) is True


def test_connector_does_not_validate_event_already_processed_by_creation_date(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "date"

    connector = fake_misp_connector(config_dict)

    with patch.object(connector, "work_manager") as mock_work_manager:
        mock_work_manager.get_state.return_value = {
            "current_event_id": "100",
            "remaining_objects_count": 0,
        }
        event = EventRestSearchListItem.model_validate(
            {
                "Event": {
                    "id": "42",
                    "date": "2026-01-01",
                }
            }
        )
        assert connector._validate_event(event) is False


def test_connector_validates_event_not_yet_processed_by_update_datetime(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"

    connector = fake_misp_connector(config_dict)

    with patch.object(connector, "work_manager") as mock_work_manager:
        mock_work_manager.get_state.return_value = {
            "last_event_date": "2026-01-01T00:00:00+00:00",
            "remaining_objects_count": 0,
        }
        event = EventRestSearchListItem.model_validate(
            {
                "Event": {
                    "id": "42",
                    "timestamp": str(
                        int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                    ),
                }
            }
        )
        assert connector._validate_event(event) is True


def test_connector_creates_misp_client_with_request_timeout_from_config(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that MISPClient is instantiated with timeout from config.misp.request_timeout.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["request_timeout"] = 90.0

    with patch("connector.connector.MISPClient") as mock_misp_client_class:
        fake_misp_connector(config_dict)
        mock_misp_client_class.assert_called_once()
        call_kwargs = mock_misp_client_class.call_args.kwargs
        assert call_kwargs["timeout"] == 90.0


def test_connector_creates_misp_client_with_request_timeout_none(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that MISPClient is instantiated with timeout=None when request_timeout is None.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["request_timeout"] = None

    with patch("connector.connector.MISPClient") as mock_misp_client_class:
        fake_misp_connector(config_dict)
        mock_misp_client_class.assert_called_once()
        call_kwargs = mock_misp_client_class.call_args.kwargs
        assert call_kwargs["timeout"] is None


def test_check_and_add_entities_to_batch_flushes_existing_buffer_on_size_limit(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["batch_size_limit"] = "1KB"
    config_dict["misp"]["batch_count"] = 9999
    connector = fake_misp_connector(config_dict)

    buffered_object = _make_identity(name="buffered-object", description="X" * 10_000)
    connector.batch_processor.add_item(buffered_object)

    max_size_limit = DataSize(config_dict["misp"]["batch_size_limit"])
    assert connector.batch_processor.get_current_batch_size() >= max_size_limit

    author = _make_identity(name="author")
    entities = [_make_identity(name="entity-1"), _make_identity(name="entity-2")]

    with patch.object(
        connector.batch_processor,
        "flush",
        side_effect=lambda: connector.batch_processor.clear_current_batch(),
    ) as mock_flush:
        connector._check_and_add_entities_to_batch(
            all_entities=entities, author=author, markings=[]
        )

    assert mock_flush.call_count == 1
    assert connector.batch_processor.get_current_batch_length() == 1 + len(entities)


def test_check_and_add_entities_to_batch_flushes_on_projected_size_limit(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["batch_size_limit"] = "30KB"
    config_dict["misp"]["batch_count"] = 9999
    connector = fake_misp_connector(config_dict)

    connector.batch_processor.add_item(_make_identity(name="already-buffered"))

    max_size_limit = DataSize(config_dict["misp"]["batch_size_limit"])
    assert connector.batch_processor.get_current_batch_size() < max_size_limit

    author = _make_identity(name="author")
    entities = [
        _make_identity(name="entity-1", description="Y" * 50_000),
        _make_identity(name="entity-2"),
    ]

    with patch.object(
        connector.batch_processor,
        "flush",
        side_effect=lambda: connector.batch_processor.clear_current_batch(),
    ) as mock_flush:
        connector._check_and_add_entities_to_batch(
            all_entities=entities, author=author, markings=[]
        )

    assert mock_flush.call_count == 1
    assert connector.batch_processor.get_current_batch_length() == 1 + len(entities)


def test_check_and_add_entities_to_batch_keeps_count_based_flush_without_size_limit(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["batch_count"] = 2
    connector = fake_misp_connector(config_dict)

    connector.batch_processor.add_item(_make_identity(name="already-buffered-1"))
    connector.batch_processor.add_item(_make_identity(name="already-buffered-2"))

    author = _make_identity(name="author")
    entities = [_make_identity(name="entity-1"), _make_identity(name="entity-2")]

    with patch.object(
        connector.batch_processor,
        "flush",
        side_effect=lambda: connector.batch_processor.clear_current_batch(),
    ) as mock_flush:
        connector._check_and_add_entities_to_batch(
            all_entities=entities, author=author, markings=[]
        )

    assert mock_flush.call_count == 1
    assert connector.batch_processor.get_current_batch_length() == 1 + len(entities)


def test_check_batch_size_and_flush_does_not_flush_empty_batch_for_oversize_chunk(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["batch_size_limit"] = "1KB"
    connector = fake_misp_connector(config_dict)

    oversized_entities = [_make_identity(name="too-large", description="A" * 120_000)]

    with (
        patch.object(
            connector.batch_processor,
            "get_current_batch_length",
            return_value=0,
        ),
        patch.object(connector.batch_processor, "flush") as mock_flush,
    ):
        connector._check_batch_size_and_flush(oversized_entities)

    assert mock_flush.call_count == 0


def test_process_bundle_in_batch_sends_forced_oversize_single_entity_with_warning(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["batch_size_limit"] = "10KB"
    config_dict["misp"]["batch_count"] = 100
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    markings = []
    bundle_objects = [
        _make_identity(name="small-1"),
        _make_identity(name="huge", description="B" * 200_000),
        _make_identity(name="small-2"),
    ]
    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": "1",
                "uuid": "event-1",
                "timestamp": str(
                    int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                ),
            }
        }
    )

    with (
        patch.object(
            connector.work_manager,
            "get_state",
            return_value={"remaining_objects_count": len(bundle_objects)},
        ),
        patch.object(
            connector.work_manager,
            "check_connector_run_and_terminate",
            return_value=True,
        ),
        patch.object(
            connector.work_manager,
            "check_connector_buffering",
            return_value=False,
        ),
        patch.object(connector.work_manager, "update_state") as mock_update_state,
        patch.object(
            connector,
            "_check_and_add_entities_to_batch",
        ) as mock_add_entities,
        patch.object(connector, "_flush_batch_processor"),
        patch.object(connector.logger, "warning") as mock_warning,
    ):
        outcome = connector._process_bundle_in_batch(
            event=event,
            bundle_objects=bundle_objects,
            author=author,
            markings=markings,
        )

    sent_entities_count = sum(
        len(call.args[0]) for call in mock_add_entities.call_args_list
    )
    assert outcome is ProcessingOutcome.COMPLETED
    assert sent_entities_count == len(bundle_objects)
    assert mock_warning.call_count >= 1
    assert mock_update_state.call_count >= 1


def test_process_bundle_in_batch_buffering_keeps_remaining_count_when_batch_empty(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    markings = []
    bundle_objects = [
        _make_identity(name="entity-1"),
        _make_identity(name="entity-2"),
        _make_identity(name="entity-3"),
    ]
    initial_remaining = len(bundle_objects)
    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": "42",
                "uuid": "event-42",
                "timestamp": str(
                    int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                ),
            }
        }
    )

    state_updates = []

    def track_update_state(state_update=None, **kwargs):
        if state_update:
            state_updates.append(state_update)

    with (
        patch.object(
            connector.work_manager,
            "get_state",
            return_value={"remaining_objects_count": initial_remaining},
        ),
        patch.object(
            connector.work_manager,
            "check_connector_run_and_terminate",
            return_value=False,
        ),
        patch.object(
            connector.work_manager,
            "check_connector_buffering",
            return_value=True,
        ),
        patch.object(
            connector.batch_processor,
            "get_current_batch_length",
            return_value=0,
        ),
        patch.object(connector.batch_processor, "clear_current_batch") as mock_clear,
        patch.object(
            connector.work_manager,
            "update_state",
            side_effect=track_update_state,
        ),
    ):
        outcome = connector._process_bundle_in_batch(
            event=event,
            bundle_objects=bundle_objects,
            author=author,
            markings=markings,
        )

    assert outcome is ProcessingOutcome.BUFFERING
    assert mock_clear.call_count == 1
    assert state_updates
    assert state_updates[-1]["remaining_objects_count"] == initial_remaining


def test_process_bundle_in_batch_sets_work_name_completion_to_100_on_last_chunk(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    config_dict["misp"]["batch_count"] = 10
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    markings = []
    bundle_objects = [
        _make_identity(name="entity-1"),
        _make_identity(name="entity-2"),
        _make_identity(name="entity-3"),
    ]
    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": "12",
                "uuid": "event-12",
                "timestamp": str(
                    int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                ),
            }
        }
    )

    with (
        patch.object(
            connector.work_manager,
            "get_state",
            return_value={"remaining_objects_count": len(bundle_objects)},
        ),
        patch.object(
            connector.work_manager,
            "check_connector_run_and_terminate",
            return_value=True,
        ),
        patch.object(
            connector.work_manager,
            "check_connector_buffering",
            return_value=False,
        ),
        patch.object(connector.work_manager, "update_state"),
        patch.object(
            connector,
            "_check_and_add_entities_to_batch",
        ),
        patch.object(connector, "_flush_batch_processor"),
    ):
        outcome = connector._process_bundle_in_batch(
            event=event,
            bundle_objects=bundle_objects,
            author=author,
            markings=markings,
        )

    assert outcome is ProcessingOutcome.COMPLETED
    assert "Completion 100%" in connector.batch_processor.work_name_template


def test_process_bundle_in_batch_completion_progression_matches_processed_batches(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    config_dict["misp"]["batch_count"] = 2
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    markings = []
    bundle_objects = [
        _make_identity(name="entity-1"),
        _make_identity(name="entity-2"),
        _make_identity(name="entity-3"),
        _make_identity(name="entity-4"),
        _make_identity(name="entity-5"),
        _make_identity(name="entity-6"),
        _make_identity(name="entity-7"),
        _make_identity(name="entity-8"),
        _make_identity(name="entity-9"),
    ]
    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": "13",
                "uuid": "event-13",
                "timestamp": str(
                    int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                ),
            }
        }
    )

    work_name_snapshots = []

    def capture_and_skip_add(*args, **kwargs):
        work_name_snapshots.append(connector.batch_processor.work_name_template)

    with (
        patch.object(
            connector.work_manager,
            "get_state",
            return_value={"remaining_objects_count": len(bundle_objects)},
        ),
        patch.object(
            connector.work_manager,
            "check_connector_run_and_terminate",
            return_value=True,
        ),
        patch.object(
            connector.work_manager,
            "check_connector_buffering",
            return_value=False,
        ),
        patch.object(connector.work_manager, "update_state"),
        patch.object(
            connector,
            "_check_and_add_entities_to_batch",
            side_effect=capture_and_skip_add,
        ),
        patch.object(connector, "_flush_batch_processor"),
    ):
        outcome = connector._process_bundle_in_batch(
            event=event,
            bundle_objects=bundle_objects,
            author=author,
            markings=markings,
        )

    assert outcome is ProcessingOutcome.COMPLETED
    assert len(work_name_snapshots) == 5
    assert "Completion 0%" in work_name_snapshots[0]
    assert "Completion 22%" in work_name_snapshots[1]
    assert "Completion 44%" in work_name_snapshots[2]
    assert "Completion 66%" in work_name_snapshots[3]
    assert "Completion 88%" in work_name_snapshots[4]


def test_process_bundle_in_batch_completion_starts_from_resume_object_index(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    config_dict["misp"]["batch_count"] = 2
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    markings = []
    bundle_objects = [
        _make_identity(name="entity-1"),
        _make_identity(name="entity-2"),
        _make_identity(name="entity-3"),
        _make_identity(name="entity-4"),
        _make_identity(name="entity-5"),
        _make_identity(name="entity-6"),
        _make_identity(name="entity-7"),
        _make_identity(name="entity-8"),
        _make_identity(name="entity-9"),
    ]
    event = EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": "14",
                "uuid": "event-14",
                "timestamp": str(
                    int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                ),
            }
        }
    )

    work_name_snapshots = []

    def capture_and_skip_add(*args, **kwargs):
        work_name_snapshots.append(connector.batch_processor.work_name_template)

    with (
        patch.object(
            connector.work_manager,
            "get_state",
            # Resume at object_index = 2 on bundle of 9
            return_value={
                "remaining_objects_count": 7,
                "remaining_objects_event_id": "14",
            },
        ),
        patch.object(
            connector.work_manager,
            "check_connector_run_and_terminate",
            return_value=True,
        ),
        patch.object(
            connector.work_manager,
            "check_connector_buffering",
            return_value=False,
        ),
        patch.object(connector.work_manager, "update_state"),
        patch.object(
            connector,
            "_check_and_add_entities_to_batch",
            side_effect=capture_and_skip_add,
        ),
        patch.object(connector, "_flush_batch_processor"),
    ):
        outcome = connector._process_bundle_in_batch(
            event=event,
            bundle_objects=bundle_objects,
            author=author,
            markings=markings,
        )

    assert outcome is ProcessingOutcome.COMPLETED
    # First visible progress should reflect resumed index (2/9 ~= 22%).
    assert "Completion 22%" in work_name_snapshots[0]


def test_connector_does_not_validate_event_already_processed_by_update_datetime(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"

    connector = fake_misp_connector(config_dict)

    with patch.object(connector, "work_manager") as mock_work_manager:
        mock_work_manager.get_state.return_value = {
            "last_event_date": "2026-01-02T00:00:00+00:00",
            "remaining_objects_count": 0,
        }
        event = EventRestSearchListItem.model_validate(
            {
                "Event": {
                    "id": "42",
                    "timestamp": str(
                        int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                    ),
                }
            }
        )
        # Timestamp is the same as the last event date, so the event should be validated
        assert connector._validate_event(event) is True

        event = EventRestSearchListItem.model_validate(
            {
                "Event": {
                    "id": "42",
                    "timestamp": str(
                        int(
                            datetime.fromisoformat(
                                "2026-01-01T23:59:59+00:00"
                            ).timestamp()
                        )
                    ),
                }
            }
        )
        # Timestamp is before the last event date, so the event should not be validated
        assert connector._validate_event(event) is False


def _make_publish_timestamp_event(event_id: str, ts: int) -> EventRestSearchListItem:
    return EventRestSearchListItem.model_validate(
        {"Event": {"id": event_id, "publish_timestamp": str(ts)}}
    )


def _run_process_events(
    connector,
    events,
    buffering_at_event_index=None,
    initial_state=None,
    event_already_ingested=True,
):
    """
    Run `process_events` with all external dependencies mocked.

    Args:
        buffering_at_event_index: 0-based index of the event call at which
            ``_process_bundle_in_batch`` should return
            ``ProcessingOutcome.BUFFERING``.  ``None`` means no buffering.
        event_already_ingested: If True (default), the ExternalReference
            lookup returns a match (simulating the event was already ingested
            into OpenCTI).  If False, returns no match (event never ingested).

    Returns:
        (state dict, mock for _process_bundle_in_batch, process_events return value)
    """
    state = dict(initial_state or {})

    def track_update_state(state_update=None, **kwargs):
        if state_update:
            state.update(state_update)

    call_count = [0]

    def process_bundle_side_effect(event, bundle_objects, author, markings, **kwargs):
        idx = call_count[0]
        call_count[0] += 1
        if buffering_at_event_index is not None and idx == buffering_at_event_index:
            # Simulate what the real _process_bundle_in_batch does when it
            # detects buffering: persist the checkpoint state and signal the
            # caller to stop the event loop.
            state["last_event_date"] = connector._get_event_datetime(event).isoformat()
            state["remaining_objects_count"] = len(bundle_objects)
            return ProcessingOutcome.BUFFERING
        return ProcessingOutcome.COMPLETED

    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
        patch.object(connector, "converter") as mock_converter,
        patch.object(connector, "batch_processor"),
        patch.object(connector, "_process_bundle_in_batch") as mock_process,
    ):
        mock_helper.get_state.return_value = initial_state or {}
        mock_helper.metric = MagicMock()
        mock_helper.api.query.return_value = (
            {"data": {"externalReferences": {"edges": [{"node": {"id": "x"}}]}}}
            if event_already_ingested
            else {"data": {"externalReferences": {"edges": []}}}
        )

        mock_wm.get_state.side_effect = lambda: dict(state)
        mock_wm.update_state.side_effect = track_update_state

        mock_process.side_effect = process_bundle_side_effect

        mock_api.search_events.return_value = iter(events)
        mock_converter.process.return_value = (MagicMock(), [], [MagicMock()])

        result = connector.process_events()

    return state, mock_process, result


@freeze_time("2026-01-01 00:00:00")
def test_process_events_state_set_to_buffered_event_date_on_buffering(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that when buffering is detected inside _process_bundle_in_batch for
    event B, ``last_event_date`` is saved to event B's timestamp so the next
    run restarts from that event.

    Scenario:
    - Event A (earlier timestamp): processed normally.
    - Event B (later timestamp): _process_bundle_in_batch detects buffering
      mid-chunk → returns ProcessingOutcome.BUFFERING → loop breaks.

    Expected: after the run, ``last_event_date`` equals event B's timestamp
    (not A's), so the next run re-processes event B from the saved chunk
    offset.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    connector = fake_misp_connector(config_dict)

    ts_a = int(time.time())
    ts_b = int(time.time() + 1)

    event_a = _make_publish_timestamp_event("1", ts_a)
    event_b = _make_publish_timestamp_event("2", ts_b)

    # Buffering triggers on the second _process_bundle_in_batch call (event B)
    state, _, result = _run_process_events(
        connector, [event_a, event_b], buffering_at_event_index=1
    )

    expected = datetime.fromtimestamp(ts_b, tz=timezone.utc).isoformat()
    assert state.get("last_event_date") == expected


@freeze_time("2026-01-01 00:00:00")
def test_process_events_buffering_breaks_event_loop(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that when ``_process_bundle_in_batch`` returns
    ``ProcessingOutcome.BUFFERING`` for event B, the event loop is broken
    immediately — event B itself IS passed to the method (buffering is
    detected inside it), but any subsequent events are not processed at all.

    Scenario:
    - Event A: _process_bundle_in_batch returns COMPLETED.
    - Event B: _process_bundle_in_batch returns BUFFERING → loop breaks.
    - Event C: never reached.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    connector = fake_misp_connector(config_dict)

    ts_a = int(time.time())
    ts_b = int(time.time() + 1)
    ts_c = int(time.time() + 2)

    event_a = _make_publish_timestamp_event("1", ts_a)
    event_b = _make_publish_timestamp_event("2", ts_b)
    event_c = _make_publish_timestamp_event("3", ts_c)

    state, mock_process, _ = _run_process_events(
        connector, [event_a, event_b, event_c], buffering_at_event_index=1
    )

    # Both event A and event B were passed to _process_bundle_in_batch;
    # event C was never reached because the loop broke after event B.
    assert mock_process.call_count == 2
    assert mock_process.call_args_list[0][1]["event"] == event_a
    assert mock_process.call_args_list[1][1]["event"] == event_b


def test_process_events_adds_one_second_after_loop_completion(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Test that after the event loop completes without interruption, `last_event_date`
    is advanced by 1 second. This prevents events at the exact boundary timestamp
    from being re-queried (and reprocessed) on the next run.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    connector = fake_misp_connector(config_dict)

    with freeze_time("2026-01-01 00:00:00") as frozen_time:
        ts = int(time.time())
        event = _make_publish_timestamp_event("1", ts)

        # No buffering — loop completes normally
        state, _, result = _run_process_events(connector, [event])

        # ts == Now: process_events does not update last_event_date (handled
        # by _process_bundle_in_batch, which is mocked here).
        assert state.get("last_event_date") is None
        assert result is None

        frozen_time.move_to("2026-01-01 00:00:01")
        state, _, result = _run_process_events(connector, [event])
        expected = (
            datetime.fromtimestamp(ts, tz=timezone.utc) + timedelta(seconds=1)
        ).isoformat()
        assert state.get("last_event_date") == expected
        assert result is None


@freeze_time("2026-01-01 00:00:10")
def test_process_events_checkpoint_keeps_the_highest_event_date(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    With `date_from`, MISP returns the events in `Event.id` order, so the last
    event of a run can carry an older datetime than an earlier one. The
    checkpoint written after the loop is the highest datetime seen plus one
    second, never the last event's, so it never moves back.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["date_filter_field"] = "date_from"
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    connector = fake_misp_connector(config_dict)

    ts_newer = int(time.time()) - 2
    ts_older = int(time.time()) - 5
    events = [
        _make_publish_timestamp_event("1", ts_newer),
        _make_publish_timestamp_event("2", ts_older),
    ]

    state, _, result = _run_process_events(connector, events)

    expected = (
        datetime.fromtimestamp(ts_newer, tz=timezone.utc) + timedelta(seconds=1)
    ).isoformat()
    assert state.get("last_event_date") == expected
    assert result is None


def _make_dated_event(
    event_id: str, date: str, modified: datetime
) -> EventRestSearchListItem:
    timestamp = str(int(modified.timestamp()))
    return EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": event_id,
                "date": date,
                "timestamp": timestamp,
                "publish_timestamp": timestamp,
            }
        }
    )


def _run_process_events_against_date_from_search(
    connector,
    events,
    state,
    buffering_after_flushes=None,
    fail_after_event=None,
    converted_events=None,
    state_reads=None,
    state_updates=None,
):
    """Run `process_events` with the real batching and checkpoints, against a
    fake MISP search that behaves like `date_from`: the events whose `date` is
    on or after the day of the bound, in `Event.id` order. Each object is sent
    in its own flush. With `fail_after_event`, fetching the events after that
    event id fails.

    Returns:
        (objects sent, search bound)
    """
    sent: list[str] = []
    buffered: list[str] = []
    flushes = [0]
    search_bounds: list[datetime] = []

    def search_events(**kwargs):
        search_bounds.append(kwargs["date_value_filter"])
        day = kwargs["date_value_filter"].date().isoformat()
        for event in events:
            if event.Event.date >= day:
                yield event
                if event.Event.id == fail_after_event:
                    raise ConnectionError("MISP page request failed")

    def convert(event, **kwargs):
        if converted_events is not None:
            converted_events.append(deepcopy(event))
        objects = [f"event-{event.Event.id}-object-{index}" for index in range(3)]
        return MagicMock(), [], objects

    def add_to_batch(subchunk, author, markings):
        # Flush what was buffered, then buffer this subchunk.
        sent.extend(buffered)
        buffered[:] = subchunk
        flushes[0] += 1
        return True

    def flush():
        sent.extend(buffered)
        buffered.clear()

    def is_buffering():
        return (
            buffering_after_flushes is not None
            and flushes[0] >= buffering_after_flushes
        )

    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
        patch.object(connector, "converter") as mock_converter,
        patch.object(connector, "batch_processor") as mock_batch_processor,
        patch.object(
            connector, "_check_and_add_entities_to_batch", side_effect=add_to_batch
        ),
        patch.object(connector, "_flush_batch_processor", side_effect=flush),
        patch.object(connector, "_event_already_exists_in_opencti", return_value=True),
    ):
        mock_helper.get_state.return_value = dict(state)

        def get_state():
            if state_reads is not None:
                state_reads.append(dict(state))
            return dict(state)

        def update_state(state_update=None, **_):
            if state_updates is not None:
                state_updates.append(dict(state_update or {}))
            state.update(state_update or {})

        mock_wm.get_state.side_effect = get_state
        mock_wm.update_state.side_effect = update_state
        mock_wm.check_connector_run_and_terminate.return_value = False
        mock_wm.check_connector_buffering.side_effect = is_buffering
        mock_batch_processor.split_items_to_fit_size_limit.side_effect = (
            lambda items, **_: [items]
        )
        mock_batch_processor.clear_current_batch.side_effect = buffered.clear
        mock_api.search_events.side_effect = search_events
        mock_converter.process.side_effect = convert

        try:
            connector.process_events()
        except ConnectionError:
            # The failing page request raises out of `process_events()`; the
            # errors are reported by `process()`.
            if fail_after_event is None:
                raise

    return sent, search_bounds[0]


def _date_from_connector(datetime_attribute: str):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["date_filter_field"] = "date_from"
    config_dict["misp"]["datetime_attribute"] = datetime_attribute
    config_dict["misp"]["batch_count"] = 1
    return fake_misp_connector(config_dict)


@pytest.mark.parametrize("datetime_attribute", ["timestamp", "publish_timestamp"])
def test_process_events_date_from_sends_events_older_than_the_previous_one(
    mock_opencti_connector_helper, mock_py_misp, datetime_attribute
):
    """
    With `date_from`, MISP returns the events in `Event.id` order, so an event
    can be older than the one before it. It must still be sent: the checkpoint
    saved after each event must not become the threshold of the next events.
    """
    events = [
        _make_dated_event(
            "1", "2026-12-01", datetime(2026, 12, 10, tzinfo=timezone.utc)
        ),
        _make_dated_event(
            "2", "2026-12-05", datetime(2026, 12, 8, tzinfo=timezone.utc)
        ),
    ]
    state = {"last_event_date": datetime(2026, 11, 30, tzinfo=timezone.utc).isoformat()}

    sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector(datetime_attribute), events, state
    )

    assert sent == [f"event-{i}-object-{j}" for i in (1, 2) for j in range(3)]
    expected = datetime(2026, 12, 10, 0, 0, 1, tzinfo=timezone.utc).isoformat()
    assert state["last_event_date"] == expected


@pytest.mark.parametrize("datetime_attribute", ["timestamp", "publish_timestamp"])
def test_process_events_date_from_resumes_the_interrupted_event(
    mock_opencti_connector_helper, mock_py_misp, datetime_attribute
):
    """
    A run interrupted in the middle of an event is resumed with the same search
    bound, so MISP returns the interrupted event again even when its `date` is
    older than its timestamp: every object is sent exactly once (#8936).
    """
    events = [
        _make_dated_event(
            "1", "2026-12-01", datetime(2026, 12, 8, tzinfo=timezone.utc)
        ),
        _make_dated_event(
            "2", "2026-12-05", datetime(2026, 12, 10, tzinfo=timezone.utc)
        ),
        _make_dated_event(
            "3", "2026-12-06", datetime(2026, 12, 9, tzinfo=timezone.utc)
        ),
    ]
    start = datetime(2026, 11, 30, tzinfo=timezone.utc)
    state = {"last_event_date": start.isoformat()}

    # The connector starts buffering in the middle of event 2.
    first_run_sent, first_bound = _run_process_events_against_date_from_search(
        _date_from_connector(datetime_attribute),
        events,
        state,
        buffering_after_flushes=5,
    )
    assert state["remaining_objects_event_id"] == "2"
    assert state["remaining_objects_count"] == 2
    assert state["last_event_date"] == start.isoformat()

    second_run_sent, second_bound = _run_process_events_against_date_from_search(
        _date_from_connector(datetime_attribute), events, state
    )

    assert first_bound == second_bound == start
    assert first_run_sent + second_run_sent == [
        f"event-{i}-object-{j}" for i in (1, 2, 3) for j in range(3)
    ]
    assert state["remaining_objects_count"] == 0
    expected = datetime(2026, 12, 10, 0, 0, 1, tzinfo=timezone.utc).isoformat()
    assert state["last_event_date"] == expected


def test_process_events_date_from_resumes_a_first_run_with_its_search_bound(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    A first run computes its search bound from the current time. When it is
    interrupted, the bound is saved, so a run resumed days later searches from
    the same date and MISP still returns the interrupted event.
    """
    events = [
        _make_dated_event(
            "1", "2026-12-01", datetime(2026, 12, 8, tzinfo=timezone.utc)
        ),
        _make_dated_event(
            "2", "2026-12-02", datetime(2026, 12, 9, tzinfo=timezone.utc)
        ),
    ]
    state: dict = {}

    with freeze_time("2026-12-11 00:00:00"):
        first_run_sent, first_bound = _run_process_events_against_date_from_search(
            _date_from_connector("timestamp"),
            events,
            state,
            buffering_after_flushes=5,
        )
    with freeze_time("2026-12-14 00:00:00"):
        second_run_sent, second_bound = _run_process_events_against_date_from_search(
            _date_from_connector("timestamp"), events, state
        )

    assert first_bound == second_bound == datetime(2026, 12, 1, tzinfo=timezone.utc)
    assert first_run_sent + second_run_sent == [
        f"event-{i}-object-{j}" for i in (1, 2) for j in range(3)
    ]


@pytest.mark.parametrize(
    "event_id, remaining_objects_count, in_id_order, modified_day, expected",
    [
        ("1", 2, True, 8, False),  # before the interrupted event
        ("2", 2, True, 8, True),  # the interrupted event
        ("3", 2, True, 8, True),  # after it
        ("2", 0, True, 8, False),  # the position, completed
        ("1", 2, False, 8, True),  # no marker: state saved before it existed
    ],
)
def test_validate_event_date_from_skips_the_events_handled_by_the_interrupted_run(
    mock_opencti_connector_helper,
    mock_py_misp,
    event_id,
    remaining_objects_count,
    in_id_order,
    modified_day,
    expected,
):
    connector = _date_from_connector("timestamp")
    state = {
        "last_event_date": datetime(2026, 11, 30, tzinfo=timezone.utc).isoformat(),
        "remaining_objects_count": remaining_objects_count,
        "remaining_objects_event_id": "2",
        "remaining_objects_max_event_date": datetime(
            2026, 12, 10, tzinfo=timezone.utc
        ).isoformat(),
        "remaining_objects_in_id_order": in_id_order,
    }
    event = _make_dated_event(
        event_id, "2026-12-01", datetime(2026, 12, modified_day, tzinfo=timezone.utc)
    )

    with patch.object(connector, "work_manager") as mock_wm:
        mock_wm.get_state.return_value = state
        assert connector._validate_event(event) is expected


def test_process_events_date_from_restarts_an_interrupted_event_that_changed(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    The saved position is only valid in the bundle of the event as it was: an
    interrupted event that changed is sent again from its first object.
    """
    events = [
        _make_dated_event(
            "1", "2026-12-10", datetime(2026, 12, 10, 1, tzinfo=timezone.utc)
        ),
    ]
    state = {"last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat()}
    _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state, buffering_after_flushes=2
    )
    events[0] = _make_dated_event(
        "1", "2026-12-10", datetime(2026, 12, 10, 5, tzinfo=timezone.utc)
    )

    sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state
    )

    assert sent == [f"event-1-object-{j}" for j in range(3)]


def test_process_events_date_from_keeps_the_highest_datetime_of_the_interrupted_run(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    The checkpoint saved when a resumed run completes includes the events sent
    before the interruption.
    """
    events = [
        _make_dated_event(
            "1", "2026-12-01", datetime(2026, 12, 10, tzinfo=timezone.utc)
        ),
        _make_dated_event(
            "2", "2026-12-02", datetime(2026, 12, 9, tzinfo=timezone.utc)
        ),
    ]
    state = {"last_event_date": datetime(2026, 11, 30, tzinfo=timezone.utc).isoformat()}
    _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state, buffering_after_flushes=4
    )
    _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state
    )

    expected = datetime(2026, 12, 10, 0, 0, 1, tzinfo=timezone.utc).isoformat()
    assert state["last_event_date"] == expected
    assert state["remaining_objects_in_id_order"] is False


def test_process_events_date_from_does_not_resend_completed_events_after_a_failure(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    If the run fails between two events (here when fetching the next MISP
    page), the next run continues after the last completed event.
    """
    events = [
        _make_dated_event(
            str(i), "2026-12-01", datetime(2026, 12, 8, i, tzinfo=timezone.utc)
        )
        for i in (1, 2, 3)
    ]
    state = {"last_event_date": datetime(2026, 11, 30, tzinfo=timezone.utc).isoformat()}

    first_run_sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state, fail_after_event="2"
    )
    second_run_sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state
    )

    assert first_run_sent == [f"event-{i}-object-{j}" for i in (1, 2) for j in range(3)]
    assert second_run_sent == [f"event-3-object-{j}" for j in range(3)]


def test_process_events_date_from_does_not_resend_handled_events_or_stall(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    The events handled before an interruption are not sent again on resume:
    with a queue that keeps buffering, the run still moves forward and
    completes, and every object is sent once.
    """
    day = "2026-12-10"
    events = [
        _make_dated_event("1", day, datetime(2026, 12, 8, tzinfo=timezone.utc)),
        _make_dated_event("2", day, datetime(2026, 12, 10, tzinfo=timezone.utc)),
        _make_dated_event("3", day, datetime(2026, 12, 9, tzinfo=timezone.utc)),
        _make_dated_event("4", day, datetime(2026, 12, 9, tzinfo=timezone.utc)),
    ]
    state = {"last_event_date": datetime(2026, 12, 7, tzinfo=timezone.utc).isoformat()}
    sent: list[str] = []
    run = 0
    while run == 0 or state["remaining_objects_in_id_order"]:
        assert run < 12, "the run does not complete"
        run_sent, _ = _run_process_events_against_date_from_search(
            _date_from_connector("timestamp"), events, state, buffering_after_flushes=4
        )
        sent.extend(run_sent)
        run += 1

    assert sorted(sent) == sorted(
        f"event-{i}-object-{j}" for i in (1, 2, 3, 4) for j in range(3)
    )


@pytest.mark.parametrize(
    "date_filter_field, datetime_attribute",
    [("timestamp", "timestamp"), ("date_from", "date")],
)
def test_process_events_resets_the_keys_of_an_earlier_date_from_run(
    mock_opencti_connector_helper, mock_py_misp, date_filter_field, datetime_attribute
):
    """
    Keys left by a `date_from` run before the configuration changed are reset
    when the run starts, and an interrupted event resumes at its saved offset
    instead of being taken for a changed event.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["date_filter_field"] = date_filter_field
    config_dict["misp"]["datetime_attribute"] = datetime_attribute
    connector = fake_misp_connector(config_dict)
    event = _make_dated_event(
        "2", "2026-12-10", datetime(2026, 12, 10, tzinfo=timezone.utc)
    )
    state = {
        "last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat(),
        "remaining_objects_count": 2,
        "remaining_objects_event_id": "2",
        "current_event_id": "2",
        "remaining_objects_in_id_order": True,
        "remaining_objects_max_event_date": "2026-12-01T00:00:00+00:00",
        "remaining_objects_event_timestamp": "2026-12-01T00:00:00+00:00",
    }

    assert connector._get_partial_checkpoint(event, state) is not None

    final_state, _, _ = _run_process_events(connector, [event], initial_state=state)

    assert final_state["remaining_objects_in_id_order"] is False
    assert final_state["remaining_objects_event_timestamp"] is None
    assert final_state["remaining_objects_max_event_date"] is None


@pytest.mark.parametrize(
    "date_filter_field, datetime_attribute",
    [("timestamp", "timestamp"), ("date_from", "timestamp"), ("date_from", "date")],
)
def test_process_events_reads_the_state_once_per_event(
    mock_opencti_connector_helper, mock_py_misp, date_filter_field, datetime_attribute
):
    """
    Reading the state pings the platform: the event loop reads it once per
    event for its checks, plus once when the bundle is processed.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["date_filter_field"] = date_filter_field
    config_dict["misp"]["datetime_attribute"] = datetime_attribute
    connector = fake_misp_connector(config_dict)
    events = [
        _make_dated_event(
            str(i), "2026-12-10", datetime(2026, 12, 10, i, tzinfo=timezone.utc)
        )
        for i in range(1, 6)
    ]
    state = {"last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat()}

    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
        patch.object(connector, "converter") as mock_converter,
        patch.object(connector, "batch_processor") as mock_batch_processor,
        patch.object(connector, "_check_and_add_entities_to_batch", return_value=False),
    ):
        mock_helper.get_state.return_value = dict(state)
        mock_wm.get_state.side_effect = lambda: dict(state)
        mock_wm.check_connector_run_and_terminate.return_value = True
        mock_batch_processor.split_items_to_fit_size_limit.side_effect = (
            lambda items, **_: [items]
        )
        mock_api.search_events.return_value = iter(events)
        mock_converter.process.return_value = (MagicMock(), [], [MagicMock()])

        connector.process_events()

    # Two reads per event, and one when a `date_from` run completes.
    assert mock_wm.get_state.call_count <= 2 * len(events) + 1


@pytest.mark.parametrize(
    "date_filter_field, datetime_attribute",
    [("timestamp", "timestamp"), ("date_from", "timestamp"), ("date_from", "date")],
)
def test_process_events_does_not_read_the_state_for_filtered_out_events(
    mock_opencti_connector_helper, mock_py_misp, date_filter_field, datetime_attribute
):
    """
    Events rejected by the configured filters do not read the state (each read
    pings the platform), and a run with nothing to send does not update it.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["date_filter_field"] = date_filter_field
    config_dict["misp"]["datetime_attribute"] = datetime_attribute
    config_dict["misp"]["import_owner_orgs"] = "Wanted org"
    connector = fake_misp_connector(config_dict)
    events = [
        EventRestSearchListItem.model_validate(
            {
                "Event": {
                    "id": str(i),
                    "date": "2026-12-10",
                    "timestamp": "1796860800",
                    "Org": {"name": "Other org"},
                }
            }
        )
        for i in range(1, 6)
    ]

    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
    ):
        mock_helper.get_state.return_value = {
            "last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat()
        }
        mock_api.search_events.return_value = iter(events)

        connector.process_events()

    assert mock_wm.get_state.call_count == 0
    assert mock_wm.update_state.call_count == 0


def _event_with_timestamps(event_id, date, modified, published, attributes=None):
    event = {
        "id": event_id,
        "date": date,
        "timestamp": str(int(modified.timestamp())),
        "publish_timestamp": str(int(published.timestamp())),
    }
    if attributes is not None:
        event["Attribute"] = attributes
    return EventRestSearchListItem.model_validate({"Event": event})


def test_process_events_date_from_restarts_an_event_edited_without_republishing(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    With `publish_timestamp`, an edit changes `Event.timestamp` but not the
    publish timestamp: the interrupted event is still sent again from its first
    object, since its bundle can differ from the one the offset belongs to.
    """
    published = datetime(2026, 12, 10, 1, tzinfo=timezone.utc)
    events = [_event_with_timestamps("1", "2026-12-10", published, published)]
    state = {"last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat()}
    _run_process_events_against_date_from_search(
        _date_from_connector("publish_timestamp"),
        events,
        state,
        buffering_after_flushes=2,
    )

    events[0] = _event_with_timestamps(
        "1", "2026-12-10", datetime(2026, 12, 10, 5, tzinfo=timezone.utc), published
    )
    sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("publish_timestamp"), events, state
    )

    assert sent == [f"event-1-object-{j}" for j in range(3)]


@freeze_time("2026-12-11 00:00:00")
def test_process_events_date_from_keeps_the_filter_of_a_restarted_event(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    A new event is built without attribute filtering. If it changes while
    interrupted, it restarts from its first object without filtering either,
    even though its first objects now exist in OpenCTI.
    """
    old_attribute = {
        "id": "1",
        "timestamp": str(int(datetime(2026, 11, 20, tzinfo=timezone.utc).timestamp())),
        "value": "10.0.0.1",
    }
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"].update(
        date_filter_field="date_from",
        datetime_attribute="timestamp",
        batch_count=1,
        attribute_timestamp_filtering=True,
    )
    modified = datetime(2026, 12, 10, 1, tzinfo=timezone.utc)
    events = [
        _event_with_timestamps("1", "2026-12-10", modified, modified, [old_attribute])
    ]
    state: dict = {}
    _run_process_events_against_date_from_search(
        fake_misp_connector(config_dict), events, state, buffering_after_flushes=2
    )
    assert state["remaining_objects_attribute_filter"] is None

    new_attribute = {
        "id": "2",
        "timestamp": str(
            int(datetime(2026, 12, 10, 5, tzinfo=timezone.utc).timestamp())
        ),
        "value": "10.0.0.2",
    }
    modified = datetime(2026, 12, 10, 5, tzinfo=timezone.utc)
    events[0] = _event_with_timestamps(
        "1", "2026-12-10", modified, modified, [old_attribute, new_attribute]
    )
    converted: list = []
    _run_process_events_against_date_from_search(
        fake_misp_connector(config_dict), events, state, converted_events=converted
    )

    assert [item.id for item in converted[0].Event.Attribute] == ["1", "2"]


def test_process_events_date_from_skips_handled_events_without_reading_the_state(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    A resumed run gets the events the interrupted run handled again; it skips
    them with the state read at the start, without reading it for each.
    """
    events = [
        _make_dated_event(
            str(i), "2026-12-10", datetime(2026, 12, 10, i, tzinfo=timezone.utc)
        )
        for i in range(1, 7)
    ]
    state = {"last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat()}
    _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state, buffering_after_flushes=17
    )
    assert state["remaining_objects_event_id"] == "6"

    reads: list = []
    sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state, state_reads=reads
    )

    assert sent == ["event-6-object-1", "event-6-object-2"]
    # Event 6 only: the loop's read and the bundle's partial checkpoint.
    assert len(reads) == 2


def test_process_events_date_from_warns_when_the_interrupted_event_is_gone(
    mock_opencti_connector_helper, mock_py_misp, caplog
):
    """
    The warning doesn't depend on the last checkpoint: a later event saves one
    that hides the missing interrupted event.
    """
    caplog.set_level(logging.WARNING)
    events = [
        _make_dated_event(
            "6", "2026-12-10", datetime(2026, 12, 10, 6, tzinfo=timezone.utc)
        )
    ]
    state = {
        "last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat(),
        "remaining_objects_count": 2,
        "remaining_objects_event_id": "5",
        "remaining_objects_max_event_date": datetime(
            2026, 12, 10, 5, tzinfo=timezone.utc
        ).isoformat(),
        "remaining_objects_in_id_order": True,
    }

    sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state
    )

    assert sent == [f"event-6-object-{j}" for j in range(3)]
    assert "Interrupted event not found again" in caplog.text


def test_process_events_date_from_warns_even_if_interrupted_again(
    mock_opencti_connector_helper, mock_py_misp, caplog
):
    """
    The warning is logged when the run passes the missing interrupted event,
    not only when it completes: interrupted again, it would never be logged.
    """
    caplog.set_level(logging.WARNING)
    events = [
        _make_dated_event(
            str(i), "2026-12-10", datetime(2026, 12, 10, i, tzinfo=timezone.utc)
        )
        for i in (6, 7)
    ]
    state = {
        "last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat(),
        "remaining_objects_count": 2,
        "remaining_objects_event_id": "5",
        "remaining_objects_max_event_date": datetime(
            2026, 12, 10, 5, tzinfo=timezone.utc
        ).isoformat(),
        "remaining_objects_in_id_order": True,
    }

    _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state, buffering_after_flushes=4
    )

    assert state["remaining_objects_event_id"] == "7"
    assert caplog.text.count("Interrupted event not found again") == 1


def test_process_events_date_from_clears_the_position_with_the_last_event_date(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    The completed run clears its position in the same state update as the new
    `last_event_date`: a failure between two updates can't lose the position
    while the search bound still points at the start of the run.
    """
    events = [
        _make_dated_event(
            str(i), "2026-12-10", datetime(2026, 12, 10, i, tzinfo=timezone.utc)
        )
        for i in (1, 2)
    ]
    state = {"last_event_date": datetime(2026, 12, 9, tzinfo=timezone.utc).isoformat()}
    updates: list = []

    _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state, state_updates=updates
    )

    clearing = [u for u in updates if u.get("remaining_objects_in_id_order") is False]
    assert len(clearing) == 1
    assert clearing[0]["remaining_objects_count"] == 0
    assert (
        clearing[0]["last_event_date"]
        == datetime(2026, 12, 10, 2, 0, 1, tzinfo=timezone.utc).isoformat()
    )


def test_process_events_date_from_drops_the_checkpoint_of_an_event_not_returned(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    If the interrupted event is not returned again (deleted, or its date moved
    in MISP), the completed run drops its checkpoint, so that the next runs do
    not keep applying its position.
    """
    events = [
        _make_dated_event(
            "3", "2026-12-10", datetime(2026, 12, 9, tzinfo=timezone.utc)
        ),
    ]
    state = {
        "last_event_date": datetime(2026, 11, 30, tzinfo=timezone.utc).isoformat(),
        "remaining_objects_count": 2,
        "remaining_objects_event_id": "5",
        "remaining_objects_max_event_date": datetime(
            2026, 12, 10, tzinfo=timezone.utc
        ).isoformat(),
        "remaining_objects_in_id_order": True,
    }

    # Event 3 comes before the interrupted event 5, which is not returned.
    first_run_sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state
    )
    assert first_run_sent == []
    assert state["remaining_objects_count"] == 0
    assert state["remaining_objects_in_id_order"] is False

    # Event 3 changes: the position no longer applies, so it is sent.
    events[0] = _make_dated_event(
        "3", "2026-12-10", datetime(2026, 12, 11, tzinfo=timezone.utc)
    )
    second_run_sent, _ = _run_process_events_against_date_from_search(
        _date_from_connector("timestamp"), events, state
    )
    assert second_run_sent == [f"event-3-object-{j}" for j in range(3)]


@pytest.mark.parametrize(
    "date_filter_field, datetime_attribute, saves_event_date",
    [
        ("timestamp", "timestamp", True),
        ("date_from", "date", True),
        ("date_from", "timestamp", False),
    ],
)
def test_save_event_checkpoint_event_date_depends_on_the_event_order(
    mock_opencti_connector_helper,
    mock_py_misp,
    date_filter_field,
    datetime_attribute,
    saves_event_date,
):
    """
    The event datetime is only saved as `last_event_date` when MISP returns the
    events in that datetime order. Otherwise it is the date the run started
    from.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["date_filter_field"] = date_filter_field
    config_dict["misp"]["datetime_attribute"] = datetime_attribute
    connector = fake_misp_connector(config_dict)
    event = _make_dated_event(
        "7", "2026-12-01", datetime(2026, 12, 8, tzinfo=timezone.utc)
    )

    run_start = datetime(2026, 11, 30, tzinfo=timezone.utc)
    connector._run_start_date = run_start
    with patch.object(connector, "work_manager") as mock_wm:
        connector._save_event_checkpoint(event, 3)

    saved = mock_wm.update_state.call_args.kwargs["state_update"]
    expected_date = (
        connector._get_event_datetime(event) if saves_event_date else run_start
    )
    assert saved["last_event_date"] == expected_date.isoformat()
    assert ("remaining_objects_in_id_order" in saved) is not saves_event_date
    assert saved["remaining_objects_event_id"] == "7"
    assert saved["remaining_objects_count"] == 3


@pytest.mark.parametrize(
    "import_from_date, expected_logs",
    [
        (
            None,
            [
                "Retrieved state - {'prefix': '[Connector]', 'initial_state': {}}",
                "Starting MISP full ingestion... - {'prefix': '[Connector]'}",
                "Connector has never run - {'last_event_date': FakeDatetime(2025, 12, 22, 12, 0, tzinfo=datetime.timezone.utc)}",
                "Fetching MISP events with filters: - {'prefix': '[Connector]', 'date_field_filter': 'timestamp', 'date_value_filter': FakeDatetime(2025, 12, 22, 12, 0, tzinfo=datetime.timezone.utc), 'datetime_attribute': 'publish_timestamp', 'keyword': None, 'included_tags': [], 'excluded_tags': [], 'included_org_creators': [], 'excluded_org_creators': [], 'enforce_warning_list': False, 'with_attachments': False, 'limit': 10}",
                "MISP event found - Processing... - {'prefix': '[Connector]', 'event_id': '1', 'event_uuid': None}",
                "Converted to STIX entities - {'prefix': '[Connector]', 'entities_count': 2}",
                "Updating last event date (add 1 second) to avoid processing the same event again - {'prefix': '[Connector]', 'last_event_date': '2025-12-27T12:00:01+00:00'}",
            ],
        ),
        (
            "2026-01-01",
            [
                "Retrieved state - {'prefix': '[Connector]', 'initial_state': {}}",
                "Starting MISP full ingestion... - {'prefix': '[Connector]'}",
                "Connector has never run - {'last_event_date': FakeDatetime(2026, 1, 1, 0, 0, tzinfo=datetime.timezone.utc)}",
                "Fetching MISP events with filters: - {'prefix': '[Connector]', 'date_field_filter': 'timestamp', 'date_value_filter': FakeDatetime(2026, 1, 1, 0, 0, tzinfo=datetime.timezone.utc), 'datetime_attribute': 'publish_timestamp', 'keyword': None, 'included_tags': [], 'excluded_tags': [], 'included_org_creators': [], 'excluded_org_creators': [], 'enforce_warning_list': False, 'with_attachments': False, 'limit': 10}",
                "MISP event found - Processing... - {'prefix': '[Connector]', 'event_id': '1', 'event_uuid': None}",
                "Converted to STIX entities - {'prefix': '[Connector]', 'entities_count': 2}",
                "Updating last event date (add 1 second) to avoid processing the same event again - {'prefix': '[Connector]', 'last_event_date': '2025-12-27T12:00:01+00:00'}",
            ],
        ),
    ],
)
@freeze_time("2026-01-01 12:00:00")
def test_process_events_first_run(
    caplog, mock_opencti_connector_helper, mock_py_misp, import_from_date, expected_logs
):
    """
    Test that if import_from_date is not set, last_event_date will be 10 days
    before today. Else, use the import_from_date date.
    """
    caplog.set_level(logging.DEBUG)

    # Given import_from_date
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    config_dict["misp"]["import_from_date"] = import_from_date
    connector = fake_misp_connector(config_dict)

    # And an event
    ts = int((datetime.now(tz=timezone.utc) - timedelta(days=5)).timestamp())
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "1", "publish_timestamp": str(ts)}}
    )

    # When we call process_events
    _run_process_events(connector, [event])

    # Then process_events should complete successfully with expected logs
    all_messages = [rec.getMessage() for rec in caplog.records]
    missing_messages = [
        msg
        for msg in expected_logs
        if not any(msg in log_msg for log_msg in all_messages)
    ]

    assert (  # noqa: S101
        not missing_messages
    ), f"Missing expected log messages: {missing_messages}"


# --------------------------------------------------------------------------- #
#  Attribute-level timestamp filtering tests
# --------------------------------------------------------------------------- #


def _make_event_with_attributes(
    event_id: str,
    event_ts: int,
    attributes: list[dict] | None = None,
    objects: list[dict] | None = None,
) -> EventRestSearchListItem:
    """Build an EventRestSearchListItem with explicit attributes and objects."""
    event_dict: dict = {
        "id": event_id,
        "uuid": f"00000000-0000-0000-0000-{event_id.zfill(12)}",
        "info": f"Test event {event_id}",
        "date": "2026-01-15",
        "timestamp": str(event_ts),
        "publish_timestamp": str(event_ts),
        "threat_level_id": "2",
        "Orgc": {"name": "TestOrg"},
    }
    if attributes is not None:
        event_dict["Attribute"] = attributes
    if objects is not None:
        event_dict["Object"] = objects
    return EventRestSearchListItem.model_validate({"Event": event_dict})


class TestEventAlreadyExistsInOpencti:
    """Tests for ``Misp._event_already_exists_in_opencti``."""

    @staticmethod
    def _mock_query_result(found: bool):
        """Return a mock GraphQL response for externalReferences query."""
        if found:
            return {"data": {"externalReferences": {"edges": [{"node": {"id": "x"}}]}}}
        return {"data": {"externalReferences": {"edges": []}}}

    def test_returns_true_when_external_ref_found(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes("1", 1000, attributes=[])

        with patch.object(connector, "helper") as mock_helper:
            mock_helper.api.query.return_value = self._mock_query_result(True)
            assert connector._event_already_exists_in_opencti(event) is True
            mock_helper.api.query.assert_called_once()

    def test_returns_false_when_external_ref_not_found(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes("1", 1000, attributes=[])

        with patch.object(connector, "helper") as mock_helper:
            mock_helper.api.query.return_value = self._mock_query_result(False)
            assert connector._event_already_exists_in_opencti(event) is False

    def test_queries_by_event_uuid(self, mock_opencti_connector_helper, mock_py_misp):
        """Verifies the query uses the MISP event UUID as external_id filter."""
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes("1", 1000, attributes=[])

        with patch.object(connector, "helper") as mock_helper:
            mock_helper.api.query.return_value = self._mock_query_result(False)
            connector._event_already_exists_in_opencti(event)

            call_args = mock_helper.api.query.call_args
            variables = call_args[0][1]
            filters = variables["filters"]["filters"]
            ext_id_filter = next(f for f in filters if f["key"] == "external_id")
            source_filter = next(f for f in filters if f["key"] == "source_name")
            assert ext_id_filter["values"] == [event.Event.uuid]
            assert source_filter["values"] == ["MISP"]


class TestFilterEventAttributesByTimestamp:
    """Tests for ``Misp._filter_event_attributes_by_timestamp``."""

    def test_filters_old_top_level_attributes(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            attributes=[
                {"id": "1", "timestamp": "100", "value": "old"},
                {"id": "2", "timestamp": "200", "value": "new"},
                {"id": "3", "timestamp": "300", "value": "newest"},
            ],
        )

        before, after = connector._filter_event_attributes_by_timestamp(event, 200)

        assert before == 3
        assert after == 2
        assert len(event.Event.Attribute) == 2
        assert {a.value for a in event.Event.Attribute} == {"new", "newest"}

    def test_keeps_all_when_all_newer(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            500,
            attributes=[
                {"id": "1", "timestamp": "500", "value": "a"},
                {"id": "2", "timestamp": "600", "value": "b"},
            ],
        )

        before, after = connector._filter_event_attributes_by_timestamp(event, 500)

        assert before == 2
        assert after == 2

    def test_filters_all_when_all_older(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            attributes=[
                {"id": "1", "timestamp": "100", "value": "a"},
                {"id": "2", "timestamp": "200", "value": "b"},
            ],
        )

        before, after = connector._filter_event_attributes_by_timestamp(event, 300)

        assert before == 2
        assert after == 0  # no attributes passed the filter
        # First attribute kept as fallback for valid object_refs
        assert len(event.Event.Attribute) == 1
        assert event.Event.Attribute[0].value == "a"

    def test_filters_object_attributes_and_prunes_empty_objects(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            objects=[
                {
                    "id": "10",
                    "name": "kept-obj",
                    "timestamp": "50",
                    "Attribute": [
                        {"id": "1", "timestamp": "300", "value": "new-attr"},
                    ],
                },
                {
                    "id": "20",
                    "name": "pruned-obj",
                    "timestamp": "50",
                    "Attribute": [
                        {"id": "2", "timestamp": "100", "value": "old-attr"},
                    ],
                },
            ],
        )

        before, after = connector._filter_event_attributes_by_timestamp(event, 200)

        assert before == 2
        assert after == 1
        assert len(event.Event.Object) == 1
        assert event.Event.Object[0].name == "kept-obj"

    def test_removes_object_without_attributes_even_if_recently_modified(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Objects with no attributes are always dropped — the converter requires
        at least one attribute (object.Attribute[0]) and would raise IndexError."""
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            objects=[
                {
                    "id": "10",
                    "name": "meta-changed",
                    "timestamp": "500",
                    # No Attribute key at all
                },
            ],
        )

        before, after = connector._filter_event_attributes_by_timestamp(event, 200)

        assert before == 0
        assert after == 0
        assert len(event.Event.Object) == 0

    def test_removes_object_when_all_attributes_filtered_out(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Regression test for IndexError: object.Attribute[0] in converter.
        An object whose attributes are all older than the threshold must be
        dropped entirely, not kept with an empty Attribute list.
        The first attribute is kept as a top-level fallback for valid object_refs."""
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            600,
            objects=[
                {
                    "id": "10",
                    "name": "obj-all-old",
                    "timestamp": "600",  # object itself is recent
                    "Attribute": [
                        {"id": "1", "timestamp": "100", "value": "old1"},
                        {"id": "2", "timestamp": "200", "value": "old2"},
                    ],
                },
            ],
        )

        before, after = connector._filter_event_attributes_by_timestamp(event, 500)

        assert before == 2
        assert after == 0  # no attributes passed the filter
        # Object must be dropped — keeping it with Attribute=[] would crash the converter
        assert len(event.Event.Object) == 0
        # First attribute promoted to top-level as fallback
        assert len(event.Event.Attribute) == 1
        assert event.Event.Attribute[0].value == "old1"

    def test_removes_object_without_attributes_if_old(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            objects=[
                {"id": "10", "name": "old-meta", "timestamp": "50"},
            ],
        )

        connector._filter_event_attributes_by_timestamp(event, 200)

        assert len(event.Event.Object) == 0

    def test_handles_no_attributes_and_no_objects(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes("1", 100)

        before, after = connector._filter_event_attributes_by_timestamp(event, 200)

        assert before == 0
        assert after == 0

    def test_mixed_top_level_and_object_attributes(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            attributes=[
                {"id": "1", "timestamp": "100", "value": "old-top"},
                {"id": "2", "timestamp": "500", "value": "new-top"},
            ],
            objects=[
                {
                    "id": "10",
                    "name": "obj1",
                    "timestamp": "50",
                    "Attribute": [
                        {"id": "3", "timestamp": "400", "value": "new-obj-attr"},
                        {"id": "4", "timestamp": "100", "value": "old-obj-attr"},
                    ],
                },
            ],
        )

        before, after = connector._filter_event_attributes_by_timestamp(event, 300)

        assert before == 4
        assert after == 2
        assert len(event.Event.Attribute) == 1
        assert event.Event.Attribute[0].value == "new-top"
        assert len(event.Event.Object) == 1
        assert len(event.Event.Object[0].Attribute) == 1
        assert event.Event.Object[0].Attribute[0].value == "new-obj-attr"


class TestGetMaxAttributeTimestamp:
    """Tests for ``Misp._get_max_attribute_timestamp``."""

    def test_returns_max_from_top_level_attributes(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            attributes=[
                {"id": "1", "timestamp": "100"},
                {"id": "2", "timestamp": "300"},
                {"id": "3", "timestamp": "200"},
            ],
        )

        assert connector._get_max_attribute_timestamp(event) == 300

    def test_returns_max_from_object_attributes(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            attributes=[{"id": "1", "timestamp": "100"}],
            objects=[
                {
                    "id": "10",
                    "timestamp": "200",
                    "Attribute": [{"id": "2", "timestamp": "500"}],
                },
            ],
        )

        assert connector._get_max_attribute_timestamp(event) == 500

    def test_ignores_object_own_timestamp(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Object timestamps are not considered — only attribute timestamps matter."""
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes(
            "1",
            100,
            attributes=[{"id": "1", "timestamp": "100"}],
            objects=[
                {
                    "id": "10",
                    "timestamp": "999",
                    "Attribute": [{"id": "2", "timestamp": "50"}],
                },
            ],
        )

        assert connector._get_max_attribute_timestamp(event) == 100

    def test_returns_zero_when_no_attributes(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        connector = fake_misp_connector(deepcopy(minimal_config_dict))
        event = _make_event_with_attributes("1", 100)

        assert connector._get_max_attribute_timestamp(event) == 0


@freeze_time("2026-01-01 00:00:00")
def test_process_events_resume_with_attribute_filtering_does_not_crash(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    Regression test: when resuming a buffered bundle (``_current_bundle`` is
    already set) with ``attribute_timestamp_filtering`` enabled, the connector
    must not raise ``UnboundLocalError`` on ``filter_passed_count``.

    Before the fix, ``filter_passed_count`` was only initialised inside the
    ``if self._current_bundle is None`` branch; on resume (else branch) it
    was never set, causing a crash at the high-water mark update.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    config_dict["misp"]["attribute_timestamp_filtering"] = True
    connector = fake_misp_connector(config_dict)

    ts = int(datetime(2026, 1, 15, tzinfo=timezone.utc).timestamp())
    event = _make_event_with_attributes(
        "1",
        ts,
        attributes=[
            {"id": "1", "timestamp": str(ts), "value": "1.2.3.4"},
        ],
    )

    # Pre-set _current_bundle to simulate a resume after buffering.
    # The 5th element is filter_passed_count from the original filtering pass;
    # use None to simulate "no filtering was applied" (e.g. event not yet in
    # OpenCTI on first ingestion). The last one is the attribute filter applied.
    fake_author = MagicMock()
    fake_markings = []
    fake_bundle_objects = [MagicMock()]
    connector._current_bundle = (
        "1",
        fake_author,
        fake_markings,
        fake_bundle_objects,
        None,
        None,
    )

    initial_state = {
        "last_event_date": datetime(2026, 1, 14, tzinfo=timezone.utc).isoformat(),
        "last_attribute_timestamp": ts - 100,
    }

    state = dict(initial_state)

    def track_update_state(state_update=None, **kwargs):
        if state_update:
            state.update(state_update)

    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
        patch.object(connector, "batch_processor"),
        patch.object(
            connector,
            "_process_bundle_in_batch",
            return_value=ProcessingOutcome.COMPLETED,
        ),
    ):
        mock_helper.get_state.return_value = initial_state
        mock_helper.metric = MagicMock()
        mock_helper.api.query.return_value = {
            "data": {"externalReferences": {"edges": [{"node": {"id": "x"}}]}}
        }

        mock_wm.get_state.side_effect = lambda: dict(state)
        mock_wm.update_state.side_effect = track_update_state

        mock_api.search_events.return_value = iter([event])

        # This must not raise UnboundLocalError (caught by the inner
        # except block which would swallow it and reset _current_bundle).
        result = connector.process_events()

    assert result is None
    # _current_bundle should be cleared after successful processing
    assert connector._current_bundle is None
    # The watermark must advance — this only happens when the code does NOT
    # crash on ``filter_passed_count``.  Before the fix, the UnboundLocalError
    # was caught internally, the watermark was never updated, and the connector
    # would re-ingest the same events indefinitely.
    assert state.get("last_attribute_timestamp") == ts + 1


class TestProcessEventsAttributeTimestampFiltering:
    """Integration tests for attribute-level timestamp filtering in ``process_events``."""

    def test_first_run_no_filtering_applied_state_saved(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """First run (no last_attribute_timestamp in state): all attributes processed,
        state is updated with the max attribute timestamp."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        connector = fake_misp_connector(config_dict)

        ts = int(datetime(2026, 1, 15, tzinfo=timezone.utc).timestamp())
        event = _make_event_with_attributes(
            "1",
            ts,
            attributes=[
                {"id": "1", "timestamp": str(ts - 100), "value": "a"},
                {"id": "2", "timestamp": str(ts), "value": "b"},
            ],
        )

        state, _, result = _run_process_events(connector, [event])

        assert result is None
        # On first run, last_attribute_timestamp should be set to max + 1
        assert state.get("last_attribute_timestamp") == ts + 1

    def test_second_run_filters_old_attributes(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Second run with saved state: only new attributes are kept."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        connector = fake_misp_connector(config_dict)

        ts_old = 1000
        ts_new = 2000
        ts_threshold = 1500

        event = _make_event_with_attributes(
            "1",
            ts_new,
            attributes=[
                {"id": "1", "timestamp": str(ts_old), "value": "old"},
                {"id": "2", "timestamp": str(ts_new), "value": "new"},
            ],
        )

        initial_state = {
            "last_event_date": datetime.fromtimestamp(
                ts_old, tz=timezone.utc
            ).isoformat(),
            "last_attribute_timestamp": ts_threshold,
        }

        state, mock_process, result = _run_process_events(
            connector, [event], initial_state=initial_state
        )

        assert result is None
        # _process_bundle_in_batch should have been called (event has new attrs)
        assert mock_process.call_count == 1
        # State should be updated with the max attr timestamp + 1
        assert state.get("last_attribute_timestamp") == ts_new + 1

    def test_metadata_only_update_when_all_attributes_old(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Event is still processed for metadata when all its attributes are older than the threshold."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        connector = fake_misp_connector(config_dict)

        ts = 1000
        threshold = 2000

        event = _make_event_with_attributes(
            "1",
            ts,
            attributes=[
                {"id": "1", "timestamp": str(ts), "value": "old1"},
                {"id": "2", "timestamp": str(ts + 100), "value": "old2"},
            ],
        )

        initial_state = {
            "last_event_date": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
            "last_attribute_timestamp": threshold,
        }

        state, mock_process, result = _run_process_events(
            connector, [event], initial_state=initial_state
        )

        assert result is None
        # Event should still be processed for metadata (tags, galaxies, threat level)
        assert mock_process.call_count == 1
        # First attribute kept as fallback for valid object_refs
        processed_event = mock_process.call_args[1]["event"]
        assert len(processed_event.Event.Attribute) == 1
        assert processed_event.Event.Attribute[0].value == "old1"

    def test_disabled_by_default(self, mock_opencti_connector_helper, mock_py_misp):
        """When attribute_timestamp_filtering is False (default), no filtering occurs."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        # attribute_timestamp_filtering defaults to False
        connector = fake_misp_connector(config_dict)

        ts = 1000
        event = _make_event_with_attributes(
            "1",
            ts,
            attributes=[
                {"id": "1", "timestamp": str(ts), "value": "a"},
            ],
        )

        state, mock_process, result = _run_process_events(connector, [event])

        assert result is None
        assert mock_process.call_count == 1
        # No last_attribute_timestamp should be saved
        assert "last_attribute_timestamp" not in state

    def test_fallback_to_last_event_date_when_no_attribute_timestamp(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """When attribute filtering is enabled on an existing connector (has last_event_date
        but no last_attribute_timestamp), last_event_date is used as the filter threshold.
        """
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        connector = fake_misp_connector(config_dict)

        # last_event_date = 1500 as unix timestamp
        last_event_ts = 1500
        last_event_iso = datetime.fromtimestamp(
            last_event_ts, tz=timezone.utc
        ).isoformat()

        # Event with one old attribute (ts=1000) and one new (ts=2000)
        event = _make_event_with_attributes(
            "1",
            2000,
            attributes=[
                {"id": "1", "timestamp": "1000", "value": "old"},
                {"id": "2", "timestamp": "2000", "value": "new"},
            ],
        )

        initial_state = {
            "last_event_date": last_event_iso,
            # No last_attribute_timestamp — simulates enabling the feature on existing connector
        }

        state, mock_process, result = _run_process_events(
            connector, [event], initial_state=initial_state
        )

        assert result is None
        # Event should still be processed (has attributes newer than fallback)
        assert mock_process.call_count == 1
        # State should now have last_attribute_timestamp set
        assert state.get("last_attribute_timestamp") == 2001

    def test_fallback_sends_metadata_when_all_attributes_older_than_last_event_date(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """When using last_event_date as fallback, events with only old attributes
        still get processed for metadata updates (tags, galaxies, threat level)."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        connector = fake_misp_connector(config_dict)

        last_event_ts = 5000
        last_event_iso = datetime.fromtimestamp(
            last_event_ts, tz=timezone.utc
        ).isoformat()

        # All attributes are older than the fallback threshold
        event = _make_event_with_attributes(
            "1",
            6000,
            attributes=[
                {"id": "1", "timestamp": "1000", "value": "old1"},
                {"id": "2", "timestamp": "2000", "value": "old2"},
            ],
        )

        initial_state = {
            "last_event_date": last_event_iso,
        }

        state, mock_process, result = _run_process_events(
            connector, [event], initial_state=initial_state
        )

        assert result is None
        # Event should still be processed for metadata (tags, galaxies, threat level)
        # even though no attributes matched the filter
        assert mock_process.call_count == 1
        # First attribute kept as fallback for valid object_refs
        processed_event = mock_process.call_args[1]["event"]
        assert len(processed_event.Event.Attribute) == 1
        assert processed_event.Event.Attribute[0].value == "old1"

    def test_new_event_skips_filtering_when_not_in_opencti(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """When the event's report does not exist in OpenCTI yet (first ingestion),
        attribute filtering is skipped entirely — all attributes are kept."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        connector = fake_misp_connector(config_dict)

        threshold = 5000
        # All attributes are older than the threshold
        event = _make_event_with_attributes(
            "1",
            6000,
            attributes=[
                {"id": "1", "timestamp": "1000", "value": "old1"},
                {"id": "2", "timestamp": "2000", "value": "old2"},
                {"id": "3", "timestamp": "3000", "value": "old3"},
            ],
        )

        initial_state = {
            "last_event_date": datetime.fromtimestamp(
                1000, tz=timezone.utc
            ).isoformat(),
            "last_attribute_timestamp": threshold,
        }

        state, mock_process, result = _run_process_events(
            connector,
            [event],
            initial_state=initial_state,
            event_already_ingested=False,
        )

        assert result is None
        assert mock_process.call_count == 1
        # All 3 attributes should be kept (no filtering applied)
        processed_event = mock_process.call_args[1]["event"]
        assert len(processed_event.Event.Attribute) == 3

    def test_fallback_attribute_does_not_regress_watermark(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """When all attributes are filtered out, the fallback attribute's old
        timestamp must NOT lower the persisted last_attribute_timestamp."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        connector = fake_misp_connector(config_dict)

        threshold = 5000
        # All attributes are older than the threshold
        event = _make_event_with_attributes(
            "1",
            6000,
            attributes=[
                {"id": "1", "timestamp": "1000", "value": "old1"},
                {"id": "2", "timestamp": "2000", "value": "old2"},
            ],
        )

        initial_state = {
            "last_event_date": datetime.fromtimestamp(
                1000, tz=timezone.utc
            ).isoformat(),
            "last_attribute_timestamp": threshold,
        }

        state, mock_process, result = _run_process_events(
            connector, [event], initial_state=initial_state
        )

        assert result is None
        assert mock_process.call_count == 1
        # last_attribute_timestamp must NOT be regressed to 1000 or 2000
        # It should remain at the original threshold (no update)
        assert state.get("last_attribute_timestamp") == threshold


class TestAttributeFilteringEndToEnd:
    """End-to-end tests exercising the full pipeline (filter → converter → bundle)
    without mocking the converter. Validates the 3 scenarios:
    1. New event (first run, no filtering) → report + observables + galaxies
    2. Updated event with some new attributes → report + subset of observables + galaxies
    3. Metadata-only update (all attrs filtered) → report + galaxies, no observables
    """

    @staticmethod
    def _make_event_with_galaxy(
        event_id: str,
        event_ts: int,
        attributes: list[dict],
        galaxy_name: str = "APT28",
    ) -> EventRestSearchListItem:
        """Build an event with attributes and a threat-actor galaxy."""
        return EventRestSearchListItem.model_validate(
            {
                "Event": {
                    "id": event_id,
                    "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "info": f"Test event {event_id}",
                    "date": "2026-01-15",
                    "timestamp": str(event_ts),
                    "publish_timestamp": str(event_ts),
                    "threat_level_id": "2",
                    "Orgc": {"name": "TestOrg"},
                    "Attribute": attributes,
                    "Object": [],
                    "Galaxy": [
                        {
                            "uuid": "11111111-2222-3333-4444-555555555555",
                            "name": "Threat Actor",
                            "type": "threat-actor",
                            "namespace": "misp",
                            "GalaxyCluster": [
                                {
                                    "uuid": "66666666-7777-8888-9999-aaaaaaaaaaaa",
                                    "value": galaxy_name,
                                    "description": f"The {galaxy_name} group",
                                    "meta": {
                                        "synonyms": [
                                            galaxy_name,
                                            f"{galaxy_name}-alias",
                                        ]
                                    },
                                }
                            ],
                        }
                    ],
                    "Tag": [
                        {
                            "id": "1",
                            "name": "tlp:amber",
                            "colour": "#FFC000",
                            "is_galaxy": False,
                        }
                    ],
                }
            }
        )

    @staticmethod
    def _ip_attribute(attr_id: str, timestamp: str, value: str) -> dict:
        return {
            "id": attr_id,
            "uuid": f"attr-uuid-{attr_id}",
            "type": "ip-dst",
            "category": "Network activity",
            "value": value,
            "timestamp": timestamp,
            "to_ids": True,
            "comment": "",
        }

    def test_new_event_full_processing(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Case 1: First run, no filtering — all attributes + galaxies in bundle."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        config_dict["misp"]["create_indicators"] = True
        config_dict["misp"]["create_observables"] = True
        connector = fake_misp_connector(config_dict)

        ts = 1000
        event = self._make_event_with_galaxy(
            "1",
            ts,
            attributes=[
                self._ip_attribute("1", str(ts - 100), "1.2.3.4"),
                self._ip_attribute("2", str(ts), "5.6.7.8"),
            ],
        )

        # No filtering (first run) — call converter directly
        author, markings, bundle_objects = connector.converter.process(
            event=event, include_relationships=True
        )

        # Should have: author, observables/indicators, galaxy intrusion-set, report
        assert author is not None
        assert author.name == "TestOrg"

        stix_types = [obj["type"] for obj in bundle_objects]
        assert "report" in stix_types
        # Galaxy produces an intrusion-set
        assert "intrusion-set" in stix_types
        # Attributes produce observables (ipv4-addr)
        assert "ipv4-addr" in stix_types
        # Count IPs — should be 2
        ip_count = sum(1 for t in stix_types if t == "ipv4-addr")
        assert ip_count == 2

    def test_partial_attribute_update(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Case 2: Some attributes filtered, only new ones in bundle + galaxies."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        config_dict["misp"]["create_indicators"] = True
        config_dict["misp"]["create_observables"] = True
        connector = fake_misp_connector(config_dict)

        ts_old = 1000
        ts_new = 2000
        threshold = 1500

        event = self._make_event_with_galaxy(
            "1",
            ts_new,
            attributes=[
                self._ip_attribute("1", str(ts_old), "1.2.3.4"),
                self._ip_attribute("2", str(ts_new), "5.6.7.8"),
            ],
        )

        # Apply filtering
        before, after = connector._filter_event_attributes_by_timestamp(
            event, threshold
        )
        assert before == 2
        assert after == 1

        # Run converter on filtered event
        author, markings, bundle_objects = connector.converter.process(
            event=event, include_relationships=True
        )

        stix_types = [obj["type"] for obj in bundle_objects]
        assert "report" in stix_types
        assert "intrusion-set" in stix_types
        # Only 1 IP should remain (5.6.7.8)
        ip_count = sum(1 for t in stix_types if t == "ipv4-addr")
        assert ip_count == 1
        # The remaining IP should be 5.6.7.8
        ips = [obj for obj in bundle_objects if obj["type"] == "ipv4-addr"]
        assert ips[0]["value"] == "5.6.7.8"

    def test_metadata_only_update_keeps_first_attribute_as_fallback(
        self, mock_opencti_connector_helper, mock_py_misp
    ):
        """Case 3: All attributes filtered — first attribute kept as fallback,
        report + galaxies + 1 observable (upsert no-op in OpenCTI)."""
        config_dict = deepcopy(minimal_config_dict)
        config_dict["misp"]["attribute_timestamp_filtering"] = True
        config_dict["misp"]["create_indicators"] = True
        config_dict["misp"]["create_observables"] = True
        connector = fake_misp_connector(config_dict)

        ts_old = 1000
        threshold = 2000

        event = self._make_event_with_galaxy(
            "1",
            threshold + 500,  # event.timestamp is recent (metadata changed)
            attributes=[
                self._ip_attribute("1", str(ts_old), "1.2.3.4"),
                self._ip_attribute("2", str(ts_old + 100), "5.6.7.8"),
            ],
        )

        # Apply filtering — all attrs are old, but first is kept as fallback
        before, after = connector._filter_event_attributes_by_timestamp(
            event, threshold
        )
        assert before == 2
        assert after == 0  # no attributes passed the filter
        # First attribute kept as fallback for valid object_refs
        assert len(event.Event.Attribute) == 1
        assert event.Event.Attribute[0].value == "1.2.3.4"

        # Run converter on event with fallback attribute
        author, markings, bundle_objects = connector.converter.process(
            event=event, include_relationships=True
        )

        stix_types = [obj["type"] for obj in bundle_objects]
        # Report is still produced
        assert "report" in stix_types
        # Galaxy intrusion-set is still produced
        assert "intrusion-set" in stix_types
        # Exactly 1 observable (the fallback attribute) — not 2
        ip_count = sum(1 for t in stix_types if t == "ipv4-addr")
        assert ip_count == 1
        # Report's object_refs should contain the galaxy intrusion-set
        report = next(obj for obj in bundle_objects if obj["type"] == "report")
        assert any(
            (
                ref.startswith("intrusion-set--")
                if isinstance(ref, str)
                else ref["type"] == "intrusion-set"
            )
            for ref in report["object_refs"]
        )


# --------------------------------------------------------------------------- #
#  Checkpoint and error handling when a batch cannot be sent
# --------------------------------------------------------------------------- #


def _make_timestamp_event(event_id: str) -> EventRestSearchListItem:
    return EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": event_id,
                "uuid": f"event-{event_id}",
                "timestamp": str(
                    int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
                ),
            }
        }
    )


def _run_bundle_with_real_batch_processor(
    connector, event, bundle_objects, author, state, send_bundle, buffering=None
):
    """Run `_process_bundle_in_batch` with the real batch processor, a
    stateful work manager state and a fake `send_bundle`."""

    def track_update_state(state_update=None, **kwargs):
        state.update(state_update)

    with (
        patch.object(
            connector.work_manager, "get_state", side_effect=lambda: dict(state)
        ),
        patch.object(
            connector.work_manager, "update_state", side_effect=track_update_state
        ),
        patch.object(
            connector.work_manager,
            "check_connector_run_and_terminate",
            return_value=buffering is None,
        ),
        patch.object(
            connector.work_manager,
            "check_connector_buffering",
            side_effect=buffering or [False],
        ),
        patch.object(connector.work_manager, "initiate_work", return_value="work"),
        patch.object(connector.work_manager, "work_to_process"),
        patch.object(connector.work_manager, "send_bundle", side_effect=send_bundle),
        patch("utils.batch_processor.batch_processor.time.sleep"),
    ):
        return connector._process_bundle_in_batch(
            event=event, bundle_objects=bundle_objects, author=author, markings=[]
        )


def test_process_bundle_in_batch_checkpoint_skips_no_object_when_send_fails(
    mock_opencti_connector_helper, mock_py_misp
):
    """
    A batch that cannot be sent must not be covered by the checkpoint: the
    next run resumes from the first object not sent, and no object is lost.

    With `batch_count=2`, objects go to the batch by pairs and the batch is
    flushed before the third pair is added (projected length >= 4).
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    config_dict["misp"]["batch_count"] = 2
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    bundle_objects = [_make_identity(name=f"entity-{i}") for i in range(1, 7)]
    event = _make_timestamp_event("21")
    state: dict = {}
    sent_ids: list[str] = []

    def send_once_then_fail(work_id, bundle):
        if sent_ids:
            raise ConnectionError("rabbitmq unreachable")
        sent_ids.extend(obj.id for obj in bundle)

    # First run: the first batch (author, entity-1, entity-2) is sent, every
    # attempt to send the second one (entity-3, entity-4) fails.
    with pytest.raises(MispWorkProcessingError):
        _run_bundle_with_real_batch_processor(
            connector, event, bundle_objects, author, state, send_once_then_fail
        )

    assert sent_ids == [author.id, bundle_objects[0].id, bundle_objects[1].id]
    assert state["remaining_objects_count"] == 4
    assert state["last_event_date"] == "2026-01-02T00:00:00+00:00"

    # Second run: resumes at entity-3.
    def send(work_id, bundle):
        sent_ids.extend(obj.id for obj in bundle)

    outcome = _run_bundle_with_real_batch_processor(
        connector, event, bundle_objects, author, state, send
    )

    assert outcome is ProcessingOutcome.COMPLETED
    assert {obj.id for obj in bundle_objects} <= set(sent_ids)
    assert sent_ids[3:6] == [author.id, bundle_objects[2].id, bundle_objects[3].id]
    assert state["remaining_objects_count"] == 0


def test_process_bundle_in_batch_checkpoint_saved_only_after_successful_flush(
    mock_opencti_connector_helper, mock_py_misp
):
    """Adding objects to the batch does not move the checkpoint, sending does."""
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "date"
    config_dict["misp"]["batch_count"] = 2
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    bundle_objects = [_make_identity(name=f"entity-{i}") for i in range(1, 7)]
    event = EventRestSearchListItem.model_validate(
        {"Event": {"id": "22", "uuid": "event-22", "date": "2026-01-02"}}
    )
    state: dict = {}
    saved_states: list[dict] = []

    def send(work_id, bundle):
        saved_states.append(dict(state))

    outcome = _run_bundle_with_real_batch_processor(
        connector, event, bundle_objects, author, state, send
    )

    assert outcome is ProcessingOutcome.COMPLETED
    # State as it was when each batch was sent: nothing saved before the first
    # send, then the checkpoint of the objects sent by the previous batch.
    assert saved_states == [
        {},
        {
            "last_event_date": "2026-01-02T00:00:00+00:00",
            "remaining_objects_count": 4,
            "remaining_objects_event_id": "22",
            "remaining_objects_attribute_filter": None,
            "current_event_id": "22",
        },
        {
            "last_event_date": "2026-01-02T00:00:00+00:00",
            "remaining_objects_count": 2,
            "remaining_objects_event_id": "22",
            "remaining_objects_attribute_filter": None,
            "current_event_id": "22",
        },
    ]
    assert state == {
        "last_event_date": "2026-01-02T00:00:00+00:00",
        "remaining_objects_count": 0,
        "remaining_objects_event_id": "22",
        "remaining_objects_attribute_filter": None,
        "current_event_id": "22",
    }


def test_process_bundle_in_batch_buffering_saves_only_sent_objects(
    mock_opencti_connector_helper, mock_py_misp
):
    """When buffering stops an event, the objects still in the batch are
    dropped and counted as remaining."""
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    config_dict["misp"]["batch_count"] = 2
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    bundle_objects = [_make_identity(name=f"entity-{i}") for i in range(1, 7)]
    event = _make_timestamp_event("23")
    state: dict = {}
    sent_ids: list[str] = []

    def send(work_id, bundle):
        sent_ids.extend(obj.id for obj in bundle)

    # Buffering is detected before the third pair: entity-1 and entity-2 are
    # sent by the flush before the second pair, entity-3 and entity-4 are only
    # buffered.
    outcome = _run_bundle_with_real_batch_processor(
        connector,
        event,
        bundle_objects,
        author,
        state,
        send,
        buffering=[False, False, True],
    )

    assert outcome is ProcessingOutcome.BUFFERING
    assert sent_ids == [author.id, bundle_objects[0].id, bundle_objects[1].id]
    assert state["remaining_objects_count"] == 4
    assert connector.batch_processor.get_current_batch_length() == 0


def test_process_events_fails_the_run_when_a_batch_cannot_be_sent(
    mock_opencti_connector_helper, mock_py_misp
):
    """A batch that cannot be sent fails the run instead of being logged and
    ignored, and the checkpoint of the run is not moved forward."""
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    connector = fake_misp_connector(config_dict)

    ts = int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
    events = [
        _make_publish_timestamp_event("1", ts),
        _make_publish_timestamp_event("2", ts + 1),
    ]

    def fail_on_send(**kwargs):
        # Objects left in the batch when the error happens are not sent.
        connector.batch_processor.add_item(_make_identity(name="buffered"))
        raise MispWorkProcessingError("Batch #1 processing failed")

    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
        patch.object(connector, "converter") as mock_converter,
        patch.object(
            connector, "_process_bundle_in_batch", side_effect=fail_on_send
        ) as mock_process,
    ):
        mock_helper.get_state.return_value = {}
        mock_wm.get_state.return_value = {}
        mock_api.search_events.return_value = iter(events)
        mock_converter.process.return_value = (MagicMock(), [], [MagicMock()])

        with pytest.raises(MispWorkProcessingError, match="Batch #1"):
            connector.process_events()

    assert mock_process.call_count == 1
    mock_wm.update_state.assert_not_called()
    assert connector.batch_processor.get_current_batch_length() == 0
    assert connector._current_bundle is None


def _event(event_id: str) -> EventRestSearchListItem:
    ts = int((datetime.now(tz=timezone.utc) - timedelta(days=1)).timestamp())
    return EventRestSearchListItem.model_validate(
        {"Event": {"id": event_id, "timestamp": str(ts)}}
    )


def _run_process(connector, events, convert_side_effect=None, process_side_effect=None):
    """Run `process` once as pycti does, with every external dependency mocked.

    Returns:
        (errors pycti reports to OpenCTI, mock of the work manager)
    """
    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
        patch.object(connector, "converter") as mock_converter,
        patch.object(connector, "batch_processor"),
        patch.object(connector, "_process_bundle_in_batch") as mock_process,
    ):
        mock_helper.get_state.return_value = {}
        mock_wm.get_state.return_value = {}
        mock_api.search_events.return_value = events
        mock_converter.process.side_effect = convert_side_effect
        mock_converter.process.return_value = (MagicMock(), [], [MagicMock()])
        mock_process.side_effect = process_side_effect
        mock_process.return_value = ProcessingOutcome.COMPLETED

        pycti_logger = create_autospec(logger("ERROR")("test-connector"), instance=True)
        pycti_helper = MagicMock(
            connector_info=ConnectorInfo(logger=pycti_logger),
            connector_logger=pycti_logger,
        )
        OpenCTIConnectorHelper._run_and_collect_errors(pycti_helper, connector.process)
        errors = pycti_helper.connector_info.errors

    return errors, mock_wm


def _conversions(*results):
    """Make the converter return each result in turn, or fail when it is None.

    The error is created when the converter is called, as in a real run, so the
    ErrorStore records it.
    """
    remaining = iter(results)

    def convert(*args, **kwargs):
        result = next(remaining)
        if result is None:
            raise DataConversionError("bad event")
        return result

    return convert


def _failing_search(events, error):
    """Yield the events, then fail as MISP would in the middle of a run."""
    yield from events
    raise error


def test_process_should_return_no_error_when_the_run_succeeds(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))

    errors, _ = _run_process(connector, iter([_event("1")]))

    assert errors == []


def test_process_should_not_report_the_errors_of_the_previous_run(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))
    UnknownError("previous run")

    errors, _ = _run_process(connector, iter([_event("1")]))

    assert errors == []


def test_process_should_log_an_event_that_fails_to_convert(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))
    # The pycti logger takes a meta argument, the logging one does not
    connector.logger = MagicMock()

    _run_process(
        connector,
        iter([_event("1")]),
        convert_side_effect=_conversions(None),
    )

    [call] = [
        call
        for call in connector.logger.warning.call_args_list
        if call.args[0] == "Error while converting MISP event, skipping it"
    ]
    assert call.args[1]["error"] == "bad event"


def test_process_should_skip_an_event_that_fails_to_convert_with_a_warning(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))
    converted = (MagicMock(), [], [MagicMock()])

    errors, mock_wm = _run_process(
        connector,
        iter([_event("1"), _event("2")]),
        convert_side_effect=_conversions(None, converted),
    )

    assert [error["code"] for error in errors] == ["data.conversion"]
    assert mock_wm.process_all_remaining_works.call_args.kwargs["error_flag"] is False


def test_process_should_report_the_fetch_error_after_the_warnings_of_the_run(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))

    errors, _ = _run_process(
        connector,
        _failing_search([_event("1")], ProviderApiConnectionError("cut off")),
        convert_side_effect=_conversions(None),
    )

    assert [error["code"] for error in errors] == ["data.conversion", "api.connection"]


def test_process_should_close_the_works_in_error_when_the_run_fails(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))

    _, mock_wm = _run_process(
        connector,
        _failing_search([_event("1")], ProviderApiConnectionError("cut off")),
    )

    assert mock_wm.process_all_remaining_works.call_args.kwargs["error_flag"] is True


def test_process_should_fail_the_run_on_an_event_with_an_unexpected_format(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))
    # The pycti logger takes a meta argument, the logging one does not
    connector.logger = MagicMock()
    error = ProviderApiInvalidResponseError("MISP event 1 has an unexpected format")

    errors, mock_wm = _run_process(connector, _failing_search([], error))

    assert [error["code"] for error in errors] == ["api.invalid_response"]
    assert mock_wm.process_all_remaining_works.call_args.kwargs["error_flag"] is True
    # The cursor does not move, so the next run starts again from the same event
    assert not [
        call
        for call in mock_wm.update_state.call_args_list
        if "last_event_date" in call.kwargs.get("state_update", {})
    ]


def test_process_should_report_an_unexpected_error_as_unknown(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))

    errors, _ = _run_process(connector, _failing_search([], KeyError("Event")))

    assert errors == [
        {
            "code": "other.unknown",
            "message": "KeyError: 'Event'",
            "criticity": 50,
        }
    ]


def test_process_should_close_the_works_in_error_on_an_unexpected_error(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))

    _, mock_wm = _run_process(connector, _failing_search([], KeyError("Event")))

    assert mock_wm.process_all_remaining_works.call_args.kwargs["error_flag"] is True


def test_process_should_report_a_failed_batch_as_opencti_unreachable(
    mock_opencti_connector_helper, mock_py_misp
):
    connector = fake_misp_connector(deepcopy(minimal_config_dict))
    # The pycti logger takes a meta keyword argument, the logging one does not
    connector.logger = MagicMock()

    errors, _ = _run_process(
        connector,
        iter([_event("1")]),
        process_side_effect=MispWorkProcessingError("bundle not sent", work_id="w1"),
    )

    assert [error["code"] for error in errors] == ["octi.unreachable"]
    assert errors[0]["message"] == (
        "MispWorkProcessingError: Error processing work: bundle not sent"
    )


# --------------------------------------------------------------------------- #
#  Partial checkpoints are bound to their event and attribute filter
# --------------------------------------------------------------------------- #


def test_process_bundle_in_batch_ignores_partial_checkpoint_of_another_event(
    mock_opencti_connector_helper, mock_py_misp
):
    """A saved position belongs to the interrupted event: another event (for
    example one with the same timestamp) is sent entirely."""
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "timestamp"
    config_dict["misp"]["batch_count"] = 2
    connector = fake_misp_connector(config_dict)

    author = _make_identity(name="author")
    bundle_objects = [_make_identity(name=f"entity-{i}") for i in range(1, 7)]
    event = _make_timestamp_event("24")
    state: dict = {
        "last_event_date": "2026-01-02T00:00:00+00:00",
        "remaining_objects_count": 4,
        "remaining_objects_event_id": "99",
    }
    sent_ids: list[str] = []

    def send(work_id, bundle):
        sent_ids.extend(obj.id for obj in bundle)

    outcome = _run_bundle_with_real_batch_processor(
        connector, event, bundle_objects, author, state, send
    )

    assert outcome is ProcessingOutcome.COMPLETED
    assert {obj.id for obj in bundle_objects} <= set(sent_ids)
    assert state["remaining_objects_event_id"] == "24"
    assert state["remaining_objects_count"] == 0


@pytest.mark.parametrize(
    "datetime_attribute, state, expected",
    [
        # Partial checkpoint of this event.
        (
            "timestamp",
            {"remaining_objects_count": 4, "remaining_objects_event_id": "7"},
            True,
        ),
        # Partial checkpoint of another event.
        (
            "timestamp",
            {"remaining_objects_count": 4, "remaining_objects_event_id": "8"},
            False,
        ),
        # Event sent entirely.
        (
            "timestamp",
            {"remaining_objects_count": 0, "remaining_objects_event_id": "7"},
            False,
        ),
        # State saved before `remaining_objects_event_id` existed: the event of
        # the position is unknown, the event is sent again from the start.
        ("timestamp", {"remaining_objects_count": 4}, False),
        # Same, in `date` mode, where `current_event_id` identifies it.
        ("date", {"remaining_objects_count": 4, "current_event_id": "7"}, True),
    ],
)
def test_get_partial_checkpoint(
    mock_opencti_connector_helper, mock_py_misp, datetime_attribute, state, expected
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = datetime_attribute
    connector = fake_misp_connector(config_dict)
    event = EventRestSearchListItem.model_validate({"Event": {"id": "7"}})

    with patch.object(connector.work_manager, "get_state", return_value=state):
        partial_checkpoint = connector._get_partial_checkpoint(event)

    assert (partial_checkpoint is not None) is expected


def _run_process_events_for_resume(connector, event, state, already_ingested=True):
    """Run `process_events` on a single event and return the mocks of the
    converter, the attribute filter and `_process_bundle_in_batch`."""
    with (
        patch.object(connector, "helper") as mock_helper,
        patch.object(connector, "work_manager") as mock_wm,
        patch.object(connector, "client_api") as mock_api,
        patch.object(connector, "converter") as mock_converter,
        patch.object(connector, "batch_processor"),
        patch.object(
            connector,
            "_filter_event_attributes_by_timestamp",
            return_value=(2, 1),
        ) as mock_filter,
        patch.object(
            connector,
            "_process_bundle_in_batch",
            return_value=ProcessingOutcome.COMPLETED,
        ) as mock_process,
    ):
        mock_helper.get_state.return_value = state
        mock_helper.api.query.return_value = {
            "data": {
                "externalReferences": {
                    "edges": [{"node": {"id": "x"}}] if already_ingested else []
                }
            }
        }
        mock_wm.get_state.side_effect = lambda: dict(state)
        mock_api.search_events.return_value = iter([event])
        mock_converter.process.return_value = (MagicMock(), [], [MagicMock()])

        result = connector.process_events()

    assert result is None
    return mock_converter, mock_filter, mock_process


def test_process_events_does_not_reuse_buffered_bundle_of_another_event(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    connector = fake_misp_connector(config_dict)
    stale_bundle_objects = [MagicMock()]
    connector._current_bundle = (
        "99",
        MagicMock(),
        [],
        stale_bundle_objects,
        None,
        None,
    )
    event = _make_publish_timestamp_event(
        "1", int(datetime(2026, 1, 2, tzinfo=timezone.utc).timestamp())
    )

    mock_converter, _, mock_process = _run_process_events_for_resume(
        connector, event, state={}
    )

    mock_converter.process.assert_called_once()
    assert mock_process.call_args.kwargs["bundle_objects"] is not stale_bundle_objects


@pytest.mark.parametrize("saved_filter", [None, 1_700_000_000])
def test_process_events_resumes_partial_event_with_its_attribute_filter(
    mock_opencti_connector_helper, mock_py_misp, saved_filter
):
    """
    The saved position is only valid in the bundle built with the same filter.

    Here the interrupted run did not have `last_attribute_timestamp` yet, so
    the next run would fall back to `last_event_date` as threshold, and the
    first batch made the event exist in OpenCTI: without the saved filter, the
    event would be rebuilt with fewer objects and resumed at a wrong position.
    """
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    config_dict["misp"]["attribute_timestamp_filtering"] = True
    connector = fake_misp_connector(config_dict)
    ts = int(datetime(2026, 1, 15, tzinfo=timezone.utc).timestamp())
    event = _make_event_with_attributes(
        "1", ts, attributes=[{"id": "1", "timestamp": str(ts), "value": "1.2.3.4"}]
    )
    state = {
        "last_event_date": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
        "remaining_objects_count": 4,
        "remaining_objects_event_id": "1",
        "remaining_objects_attribute_filter": saved_filter,
    }

    _, mock_filter, mock_process = _run_process_events_for_resume(
        connector, event, state
    )

    if saved_filter is None:
        mock_filter.assert_not_called()
    else:
        mock_filter.assert_called_once_with(event, saved_filter)
    assert mock_process.call_args.kwargs["attribute_filter"] == saved_filter


def test_process_events_filters_a_new_event_with_the_current_threshold(
    mock_opencti_connector_helper, mock_py_misp
):
    config_dict = deepcopy(minimal_config_dict)
    config_dict["misp"]["datetime_attribute"] = "publish_timestamp"
    config_dict["misp"]["attribute_timestamp_filtering"] = True
    connector = fake_misp_connector(config_dict)
    ts = int(datetime(2026, 1, 15, tzinfo=timezone.utc).timestamp())
    event = _make_event_with_attributes(
        "2", ts, attributes=[{"id": "1", "timestamp": str(ts), "value": "1.2.3.4"}]
    )
    state = {
        "last_event_date": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(),
        "last_attribute_timestamp": ts - 100,
        # Partial checkpoint of another event.
        "remaining_objects_count": 4,
        "remaining_objects_event_id": "1",
        "remaining_objects_attribute_filter": None,
    }

    _, mock_filter, mock_process = _run_process_events_for_resume(
        connector, event, state
    )

    mock_filter.assert_called_once_with(event, ts - 100)
    assert mock_process.call_args.kwargs["attribute_filter"] == ts - 100
