import binascii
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
def recording_errors():
    """The errors are kept only while the store is recording, as during a run."""
    ErrorStore().start_recording()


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


def test_process_base64_image_raises_a_conversion_error(connector):
    # Incorrect padding: b64decode raises binascii.Error
    with pytest.raises(DataConversionError, match="image/png") as raised:
        connector._process_base64_image("image/png", "abc")

    assert isinstance(raised.value.__cause__, binascii.Error)
    # The error is reported at the end of the run, whether the caller handles it or not
    assert ErrorStore().get_errors() == [raised.value]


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


def test_download_image_from_s3_raises_a_not_found_error(connector):
    connector.s3_client.get_object.side_effect = _s3_error("NoSuchKey")

    with pytest.raises(DataNotFoundError, match="abc123") as raised:
        connector._download_image_from_s3("abc123")

    assert ErrorStore().get_errors() == [raised.value]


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


def test_download_image_from_s3_raises_a_single_not_found_error_on_access_denied(
    connector,
):
    connector.s3_client.get_object.side_effect = _s3_error("AccessDenied")

    with pytest.raises(DataNotFoundError) as raised:
        connector._download_image_from_s3("abc123")

    assert connector.s3_client.get_object.call_count == len(IMAGE_EXTENSIONS)
    assert "AccessDenied" in str(raised.value)
    assert "s3:ListBucket" in str(raised.value)
    assert ErrorStore().get_errors() == [raised.value]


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

    with pytest.raises(expected_class) as raised:
        connector._download_image_from_s3("abc123")

    assert type(raised.value) is expected_class
    # The other extensions are not tried
    assert connector.s3_client.get_object.call_count == 2
    assert str(raised.value) == (
        "S3 error while downloading document-images/abc123.jpeg: "
        f"{error.response['Error']['Code']}"
    )
    assert raised.value.__cause__ is error
    assert ErrorStore().get_errors() == [raised.value]


S3_HASH = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


def test_process_description_logs_and_skips_an_image_not_found_in_s3(connector):
    connector.s3_client.get_object.side_effect = _s3_error("NoSuchKey")
    description = f'<img src="/api/v1/axon/files/by/sha256/{S3_HASH}">'

    new_description, images = connector._process_description(description)

    assert images == []
    assert f"embedded/{S3_HASH}.jpg" in new_description
    connector.helper.connector_logger.warning.assert_any_call(
        "Error while downloading the image from S3, skipping it",
        {
            "hash": S3_HASH,
            "error": f"Image not found in S3 for any extension. Hash: {S3_HASH}",
        },
    )
    # The skipped image is still reported at the end of the run
    assert [type(error) for error in ErrorStore().get_errors()] == [DataNotFoundError]


def test_process_description_logs_and_skips_an_image_when_s3_rejects_the_credentials(
    connector,
):
    connector.s3_client.get_object.side_effect = _s3_error("InvalidAccessKeyId")
    description = f'<img src="/api/v1/axon/files/by/sha256/{S3_HASH}">'

    _, images = connector._process_description(description)

    assert images == []
    connector.helper.connector_logger.warning.assert_any_call(
        "Error while downloading the image from S3, skipping it",
        {
            "hash": S3_HASH,
            "error": (
                f"S3 error while downloading document-images/{S3_HASH}.jpg: "
                "InvalidAccessKeyId"
            ),
        },
    )
    connector.helper.connector_logger.error.assert_not_called()
    assert [type(error) for error in ErrorStore().get_errors()] == [
        ProviderApiAuthenticationError
    ]


def test_process_description_logs_and_skips_a_corrupted_base64_image(connector):
    description = '<img src="data:image/png;base64,abc">'

    _, images = connector._process_description(description)

    assert images == []
    connector.helper.connector_logger.warning.assert_any_call(
        "Error while converting the base64 image, skipping it",
        {"error": "Failed to process base64 image/png image: Incorrect padding"},
    )
    assert [type(error) for error in ErrorStore().get_errors()] == [DataConversionError]
