import csv
from unittest.mock import MagicMock, patch

import pytest
import requests
from connector import ConnectorState, RiskListsConnector
from connector.errors import to_connector_error
from connectors_sdk import (
    ApiClientError,
    ApiForbiddenError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiServerError,
    ApiUnauthorizedError,
    DataConversionError,
    ErrorStore,
    ExternalImportConnector,
)


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (ApiUnauthorizedError("401"), "api.authentication"),
        (ApiForbiddenError("403"), "api.authorization"),
        (ApiNotFoundError("404"), "api.not_found"),
        (ApiRateLimitError("429"), "api.rate_limit"),
        (ApiServerError("500"), "api.server"),
        (ApiClientError("418"), "api.unknown"),
        (requests.exceptions.ReadTimeout("slow"), "api.timeout"),
        (requests.exceptions.ConnectTimeout("slow"), "api.timeout"),
        (requests.exceptions.ConnectionError("down"), "api.connection"),
        (csv.Error("bad csv"), "api.invalid_response"),
        (requests.exceptions.ChunkedEncodingError("cut short"), "api.invalid_response"),
        (requests.exceptions.ContentDecodingError("bad body"), "api.invalid_response"),
        (
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
            "api.invalid_response",
        ),
        (OSError("No space left on device"), "other.unknown"),
        (KeyError("Name"), "other.unknown"),
    ],
)
def test_exception_is_mapped_to_its_standard_code(error, code):
    mapped = to_connector_error(error)

    assert mapped.code == code
    assert mapped.__cause__ is error


def test_unknown_error_message_keeps_the_exception_type():
    assert str(to_connector_error(KeyError("Name"))) == "[KeyError] 'Name'"
    assert str(to_connector_error(TimeoutError())) == "[TimeoutError] TimeoutError"


def test_standard_error_is_returned_as_it_is():
    error = DataConversionError("one row")

    assert to_connector_error(error) is error


def _connector(connector_settings):
    return RiskListsConnector(
        settings=connector_settings,
        state=ConnectorState(),
        data_processors=[MagicMock()],
    )


def test_callback_returns_the_recorded_errors_in_the_pycti_format(connector_settings):
    def run(_self):
        ErrorStore().record_error(DataConversionError("2 rows failed"))

    with patch.object(ExternalImportConnector, "callback", run):
        errors = _connector(connector_settings).callback()

    assert errors == [
        {"code": "data.conversion", "message": "2 rows failed", "criticity": 30}
    ]
    assert ErrorStore().get_errors() == []


def test_callback_does_not_report_the_errors_of_a_previous_run(connector_settings):
    ErrorStore().record_error(DataConversionError("old"))

    with patch.object(ExternalImportConnector, "callback", lambda _self: None):
        assert _connector(connector_settings).callback() == []
