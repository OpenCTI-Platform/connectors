# pragma: no cover # Do not compute coverage on test files
"""Offer tests for the HTTP client of the hunt connectors."""

from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from connectors_sdk.connectors.internal_hunt.api_client import HuntApiClient
from connectors_sdk.connectors.internal_hunt.exceptions import (
    HuntAccessError,
    HuntError,
)


def answer(status: int, body: str = "{}", **headers: str) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response._content = body.encode()
    response.headers.update({"Content-Type": "application/json", **headers})
    return response


@pytest.fixture
def deadline() -> MagicMock:
    mock = MagicMock()
    mock.remaining.return_value = 30.0
    return mock


def client(*answers: Any) -> HuntApiClient:
    api = HuntApiClient("https://siem", access_hint="grant the search role.")
    api._raw_request = MagicMock(side_effect=answers)  # type: ignore[method-assign]
    return api


def test_transient_failures_are_retried(deadline: MagicMock) -> None:
    """Waiting as long as the platform asks, never past the deadline."""
    api = client(
        requests.ConnectionError(),
        answer(429, **{"Retry-After": "7"}),
        answer(200, '{"id": 1}'),
    )
    assert api.call("POST", "/search", deadline) == {"id": 1}
    assert [call.args[0] for call in deadline.sleep.call_args_list] == [1.0, 7.0]
    assert api._raw_request.call_args.kwargs["timeout"] == 30.0  # type: ignore[attr-defined]


def test_refused_account(deadline: MagicMock) -> None:
    """The analyst reads what the account lacks."""
    with pytest.raises(HuntAccessError, match="grant the search role"):
        client(answer(403)).call("GET", "/", deadline)


@pytest.mark.parametrize(
    "body",
    [
        '"Bad query"',
        '{"message": "Bad query"}',
        '{"errors": [{"message": "Bad query"}]}',
    ],
)
def test_refused_request(deadline: MagicMock, body: str) -> None:
    """A refusal is not retried, and tells what the platform answered."""
    with pytest.raises(HuntError, match=r"\(400\): Bad query$"):
        client(answer(400, body)).call("GET", "/", deadline)


@pytest.mark.parametrize("failure", [requests.Timeout(), answer(503)])
def test_platform_away(deadline: MagicMock, failure: Any) -> None:
    """It fails after a few attempts."""
    api = client(*[failure] * 4)
    with pytest.raises(HuntError):
        api.call("GET", "/", deadline)
    assert deadline.sleep.call_count == 3
