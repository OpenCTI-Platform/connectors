from unittest.mock import MagicMock

import pytest
from accenture_connector import ConnectorAccenture
from accenture_connector.connector import IMAGE_EXTENSIONS
from botocore.exceptions import ClientError
from connectors_sdk import (
    DataConversionError,
    DataNotFoundError,
    ErrorStore,
    ProviderApiAuthenticationError,
    ProviderApiNotFoundError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)


@pytest.fixture(autouse=True)
def empty_error_store():
    """ErrorStore is a singleton: each test starts and ends with an empty store."""
    ErrorStore().clear()
    yield
    ErrorStore().clear()


@pytest.fixture
def connector() -> ConnectorAccenture:
    connector = ConnectorAccenture(config=MagicMock(), helper=MagicMock())
    connector._s3_client = MagicMock()
    return connector


def _s3_error(code: str, status_code: int = 403) -> ClientError:
    return ClientError(
        {"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status_code}},
        "GetObject",
    )


def test_process_base64_image_returns_the_image(connector):
    image = connector._process_base64_image("image/jpeg", "aGVsbG8=")

    assert image["mime_type"] == "image/jpeg"
    assert image["name"].endswith(".jpg")
    assert image["data"] == "aGVsbG8="
    assert ErrorStore().get_errors() == []


def test_process_base64_image_records_a_conversion_error(connector):
    # Incorrect padding: b64decode raises binascii.Error
    image = connector._process_base64_image("image/png", "abc")

    assert image is None
    errors = ErrorStore().get_errors()
    assert len(errors) == 1
    assert type(errors[0]) is DataConversionError
    assert "image/png" in str(errors[0])


def test_download_image_from_s3_returns_the_image(connector):
    body = MagicMock()
    body.read.return_value = b"hello"
    connector.s3_client.get_object.return_value = {
        "Body": body,
        "ContentType": "image/png",
    }

    image = connector._download_image_from_s3("abc123")

    assert image["name"] == "abc123.jpg"
    assert image["mime_type"] == "image/png"
    assert image["data"] == "aGVsbG8="
    assert ErrorStore().get_errors() == []


def test_download_image_from_s3_records_a_not_found_error(connector):
    connector.s3_client.get_object.side_effect = _s3_error("NoSuchKey")

    image = connector._download_image_from_s3("abc123")

    assert image is None
    errors = ErrorStore().get_errors()
    assert len(errors) == 1
    assert type(errors[0]) is DataNotFoundError
    assert "abc123" in str(errors[0])


def test_download_image_from_s3_tries_the_next_extension_on_access_denied(connector):
    # Without s3:ListBucket, S3 answers AccessDenied for a missing key
    body = MagicMock()
    body.read.return_value = b"hello"
    connector.s3_client.get_object.side_effect = [
        _s3_error("AccessDenied"),
        _s3_error("AccessDenied"),
        {"Body": body, "ContentType": "image/png"},
    ]

    image = connector._download_image_from_s3("abc123")

    assert image["name"] == "abc123.png"
    assert ErrorStore().get_errors() == []


def test_download_image_from_s3_records_a_single_not_found_error_on_access_denied(
    connector,
):
    connector.s3_client.get_object.side_effect = _s3_error("AccessDenied")

    image = connector._download_image_from_s3("abc123")

    assert image is None
    assert connector.s3_client.get_object.call_count == len(IMAGE_EXTENSIONS)
    errors = ErrorStore().get_errors()
    assert [type(error) for error in errors] == [DataNotFoundError]
    assert "AccessDenied" in str(errors[0])
    assert "s3:ListBucket" in str(errors[0])


@pytest.mark.parametrize(
    "error, expected_class",
    [
        (_s3_error("InvalidAccessKeyId"), ProviderApiAuthenticationError),
        (_s3_error("SignatureDoesNotMatch"), ProviderApiAuthenticationError),
        (_s3_error("ExpiredToken"), ProviderApiAuthenticationError),
        (_s3_error("NoSuchBucket"), ProviderApiNotFoundError),
        (_s3_error("SlowDown"), ProviderApiRateLimitError),
        (_s3_error("RequestTimeout"), ProviderApiTimeoutError),
        (_s3_error("InternalError", status_code=500), ProviderApiServerError),
        (_s3_error("ServiceUnavailable", status_code=503), ProviderApiServerError),
        (_s3_error("SomethingElse", status_code=400), ProviderApiUnknownError),
    ],
)
def test_download_image_from_s3_stops_on_other_s3_errors(
    connector, error, expected_class
):
    connector.s3_client.get_object.side_effect = [_s3_error("NoSuchKey"), error]

    image = connector._download_image_from_s3("abc123")

    assert image is None
    # The other extensions are not tried
    assert connector.s3_client.get_object.call_count == 2
    errors = ErrorStore().get_errors()
    assert [type(error) for error in errors] == [expected_class]
    assert str(errors[0]) == (
        "S3 error while downloading document-images/abc123.jpeg: "
        f"{error.response['Error']['Code']}"
    )
