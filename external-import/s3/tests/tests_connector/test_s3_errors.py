import pytest
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    ConnectTimeoutError,
    EndpointConnectionError,
    IncompleteReadError,
    NoCredentialsError,
    ParamValidationError,
    ReadTimeoutError,
)
from connectors_sdk import (
    DataNotFoundError,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiNotFoundError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)
from s3_errors import s3_request, to_connector_error


def client_error(code, status_code, operation="ListObjectsV2"):
    return ClientError(
        {
            "Error": {"Code": code, "Message": f"{code} message"},
            "ResponseMetadata": {"HTTPStatusCode": status_code},
        },
        operation,
    )


@pytest.mark.parametrize(
    "error, expected_class, expected_code",
    [
        (
            client_error("NoSuchBucket", 404),
            ProviderApiNotFoundError,
            "api.not_found",
        ),
        (
            client_error("NoSuchKey", 404, "GetObject"),
            DataNotFoundError,
            "data.not_found",
        ),
        (
            client_error("InvalidAccessKeyId", 403),
            ProviderApiAuthenticationError,
            "api.authentication",
        ),
        (
            client_error("SignatureDoesNotMatch", 403),
            ProviderApiAuthenticationError,
            "api.authentication",
        ),
        (
            client_error("ExpiredToken", 400),
            ProviderApiAuthenticationError,
            "api.authentication",
        ),
        (
            client_error("Unauthorized", 401),
            ProviderApiAuthenticationError,
            "api.authentication",
        ),
        (
            client_error("AccessDenied", 403),
            ProviderApiAuthorizationError,
            "api.authorization",
        ),
        (
            client_error("AllAccessDisabled", 403),
            ProviderApiAuthorizationError,
            "api.authorization",
        ),
        (
            client_error("SlowDown", 503),
            ProviderApiRateLimitError,
            "api.rate_limit",
        ),
        (
            client_error("TooManyRequests", 429),
            ProviderApiRateLimitError,
            "api.rate_limit",
        ),
        (
            client_error("InternalError", 500),
            ProviderApiServerError,
            "api.server",
        ),
        (
            client_error("ServiceUnavailable", 503),
            ProviderApiServerError,
            "api.server",
        ),
        (
            client_error("PermanentRedirect", 301),
            ProviderApiUnknownError,
            "api.unknown",
        ),
        (
            ClientError({"Error": {"Code": "Weird"}}, "ListObjectsV2"),
            ProviderApiUnknownError,
            "api.unknown",
        ),
        (
            NoCredentialsError(),
            ProviderApiAuthenticationError,
            "api.authentication",
        ),
        (
            EndpointConnectionError(endpoint_url="https://s3.example.org"),
            ProviderApiConnectionError,
            "api.connection",
        ),
        (
            ConnectionClosedError(endpoint_url="https://s3.example.org"),
            ProviderApiConnectionError,
            "api.connection",
        ),
        (
            IncompleteReadError(actual_bytes=10, expected_bytes=20),
            ProviderApiConnectionError,
            "api.connection",
        ),
        (
            ConnectTimeoutError(endpoint_url="https://s3.example.org"),
            ProviderApiTimeoutError,
            "api.timeout",
        ),
        (
            ReadTimeoutError(endpoint_url="https://s3.example.org"),
            ProviderApiTimeoutError,
            "api.timeout",
        ),
        (
            ParamValidationError(report="Invalid bucket name"),
            ProviderApiUnknownError,
            "api.unknown",
        ),
    ],
)
def test_s3_failures_are_converted_to_standard_errors(
    error, expected_class, expected_code
):
    converted = to_connector_error(error, "Listing the files of prefix 'ACI'")

    assert type(converted) is expected_class
    assert converted.code == expected_code
    assert str(converted).startswith("Listing the files of prefix 'ACI' failed: ")


@pytest.mark.parametrize(
    "error, hint",
    [
        (client_error("NoSuchBucket", 404), "Check S3_BUCKET_NAME"),
        (client_error("InvalidAccessKeyId", 403), "Check S3_ACCESS_KEY_ID"),
        (client_error("AccessDenied", 403), "can list, read and delete"),
        (
            EndpointConnectionError(endpoint_url="https://s3.example.org"),
            "Check S3_ENDPOINT_URL",
        ),
    ],
)
def test_converted_errors_tell_the_user_what_to_check(error, hint):
    assert hint in str(to_connector_error(error, "Listing"))


def test_s3_request_raises_the_standard_error_from_the_s3_failure():
    failure = client_error("NoSuchBucket", 404)

    with pytest.raises(ProviderApiNotFoundError) as error_info:
        with s3_request("Listing the files of prefix 'ACI'"):
            raise failure

    assert error_info.value.__cause__ is failure


def test_s3_request_lets_other_errors_through():
    with pytest.raises(KeyError):
        with s3_request("Listing the files of prefix 'ACI'"):
            raise KeyError("Contents")
