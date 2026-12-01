"""Conversion of the S3 client failures into standard connector errors.

boto3 raises a `ClientError` when S3 answers with an error, carrying the S3 error
code and the HTTP status, and a `BotoCoreError` when no answer could be read
(endpoint unreachable, timeout, missing credentials...). `s3_request` turns them
into the standard connector error of connectors-sdk matching the failure, with a
message telling the user what to check: a `ProviderApiError`, or a
`DataNotFoundError` when only the requested file does not exist.
"""

from collections.abc import Iterator
from contextlib import contextmanager

from botocore import exceptions as botocore_errors
from connectors_sdk import (
    ConnectorError,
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

# S3 error codes of rejected credentials. S3 answers them with HTTP 403, like a
# lack of permission, so the code tells them apart.
AUTHENTICATION_ERROR_CODES = {
    "ExpiredToken",
    "InvalidAccessKeyId",
    "InvalidSecurity",
    "InvalidToken",
    "SignatureDoesNotMatch",
    "TokenRefreshRequired",
}
# S3 answers "SlowDown" with HTTP 503: the code tells it apart from a server error.
RATE_LIMIT_ERROR_CODES = {
    "RequestLimitExceeded",
    "SlowDown",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
}

CREDENTIALS_HINT = "Check S3_ACCESS_KEY_ID and S3_SECRET_ACCESS_KEY."


def error_for_client_error(
    error: botocore_errors.ClientError, action: str
) -> ConnectorError:
    """Build the standard error matching an error answered by S3."""
    code = error.response.get("Error", {}).get("Code", "")
    status_code = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    reason = f"{action} failed: {error}"
    if code in AUTHENTICATION_ERROR_CODES or status_code == 401:
        return ProviderApiAuthenticationError(f"{reason}. {CREDENTIALS_HINT}")
    if code in RATE_LIMIT_ERROR_CODES or status_code == 429:
        return ProviderApiRateLimitError(reason)
    if code == "NoSuchKey":
        # One file is missing, typically deleted since it was listed
        return DataNotFoundError(reason)
    if code == "NoSuchBucket":
        return ProviderApiNotFoundError(
            f"{reason}. Check S3_BUCKET_NAME, S3_REGION and S3_ENDPOINT_URL."
        )
    if status_code == 403:
        return ProviderApiAuthorizationError(
            f"{reason}. Check that the S3 credentials can list, read and delete "
            "the files of the bucket."
        )
    if status_code == 404:
        return ProviderApiNotFoundError(reason)
    if status_code is not None and status_code >= 500:
        return ProviderApiServerError(reason)
    return ProviderApiUnknownError(reason)


def to_connector_error(error: Exception, action: str) -> ConnectorError:
    """Convert a boto3 failure into the matching standard error."""
    if isinstance(error, botocore_errors.ClientError):
        return error_for_client_error(error, action)
    reason = f"{action} failed: {error}"
    if isinstance(
        error,
        (botocore_errors.NoCredentialsError, botocore_errors.PartialCredentialsError),
    ):
        return ProviderApiAuthenticationError(f"{reason}. {CREDENTIALS_HINT}")
    # Before the connection errors: a connect timeout is one too
    if isinstance(
        error, (botocore_errors.ConnectTimeoutError, botocore_errors.ReadTimeoutError)
    ):
        return ProviderApiTimeoutError(reason)
    if isinstance(
        error,
        (
            botocore_errors.ConnectionError,
            botocore_errors.HTTPClientError,
            botocore_errors.IncompleteReadError,
        ),
    ):
        return ProviderApiConnectionError(
            f"{reason}. Check S3_ENDPOINT_URL and the network access to S3."
        )
    return ProviderApiUnknownError(reason)


@contextmanager
def s3_request(action: str) -> Iterator[None]:
    """Raise the matching standard error when a boto3 call of the block fails.

    Args:
        action: What the block does, starting the error message, e.g.
            "Listing the files of prefix 'ACI_Vuln'".
    """
    try:
        yield
    except (botocore_errors.BotoCoreError, botocore_errors.ClientError) as err:
        raise to_connector_error(err, action) from err
