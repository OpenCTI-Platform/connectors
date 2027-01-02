import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
import requests
from connector.client import LogScaleClient
from connectors_sdk.connectors.internal_hunt.exceptions import (
    HuntError,
    HuntQueryTimeoutError,
)

START = datetime(2026, 12, 17, tzinfo=timezone.utc)
END = datetime(2026, 12, 24, tzinfo=timezone.utc)
JOBS = "/humio/api/v1/repositories/search-all/queryjobs"


def answer(body, status=200):
    response = requests.Response()
    response.status_code = status
    response._content = json.dumps(body).encode()
    response.headers["Content-Type"] = "application/json"
    return response


def client_of(settings, *answers):
    client = LogScaleClient(settings.crowdstrike_logscale_hunt)
    client._session.request = MagicMock(side_effect=answers)
    return client


def calls_of(client):
    return [
        (call.args[0], call.args[1].split(".com")[-1].split(".example")[-1])
        for call in client._session.request.call_args_list
    ]


@pytest.fixture
def deadline():
    mock = MagicMock()
    mock.remaining.return_value = 60.0
    return mock


TOKEN = {"access_token": "bearer", "expires_in": 1799}
DONE = {
    "done": True,
    "events": [{"_count": "1"}],
    "warnings": ["slow"],
    "metaData": {"isAggregate": True, "extraData": {"hasMoreEvents": "true"}},
}


def test_falcon_query(falcon, deadline):
    client = client_of(
        falcon,
        answer(TOKEN, 201),
        answer({"id": "job 1"}),
        answer({"done": False, "metaData": {"pollAfter": 250}}),
        answer(DONE),
        answer({}, 204),
    )
    result = client.query("a | count()", START, END, deadline)
    assert (result.is_aggregate, result.has_more) == (True, True)
    assert result.warnings == ["slow"]
    deadline.sleep.assert_called_once_with(0.25)
    assert calls_of(client) == [
        ("POST", "/oauth2/token"),
        ("POST", JOBS),
        ("GET", f"{JOBS}/job%201"),
        ("GET", f"{JOBS}/job%201"),
        ("DELETE", f"{JOBS}/job%201"),
    ]
    login, created = client._session.request.call_args_list[:2]
    assert "headers" not in login.kwargs
    assert created.kwargs["headers"] == {"Authorization": "Bearer bearer"}
    assert created.kwargs["allow_redirects"] is False
    assert created.kwargs["json"] == {
        "queryString": "a | count()",
        "start": 1797465600000,
        "end": 1798070400000,
        "isLive": False,
    }


def test_logscale_query_uses_its_token(logscale, deadline):
    client = client_of(logscale, answer({"id": "1"}), answer(DONE), answer({}, 204))
    client.query("a", START, END, deadline)
    assert calls_of(client)[0] == ("POST", "/api/v1/repositories/my%20repo/queryjobs")
    headers = client._session.request.call_args_list[0].kwargs["headers"]
    assert headers == {"Authorization": "Bearer token"}


def test_the_job_is_deleted_when_time_runs_out(falcon, deadline):
    client = client_of(
        falcon,
        answer(TOKEN, 201),
        answer({"id": "1"}),
        answer({"done": False}),
        requests.ConnectionError(),  # deleting it fails too: the first error is kept
    )
    deadline.sleep.side_effect = HuntQueryTimeoutError("slow")
    with pytest.raises(HuntQueryTimeoutError):
        client.query("a", START, END, deadline)
    assert calls_of(client)[-1][0] == "DELETE"


@pytest.mark.parametrize("status", [{"cancelled": True}, ["unexpected"]])
def test_no_result_is_a_failure(falcon, deadline, status):
    client = client_of(
        falcon,
        answer(TOKEN, 201),
        answer({"id": "1"}),
        answer(status),
        answer({}, 204),
    )
    with pytest.raises(HuntError):
        client.query("a", START, END, deadline)


def test_a_redirect_is_not_followed(falcon, deadline):
    client = client_of(falcon, answer("moved", 302))
    with pytest.raises(HuntError, match="check base_url"):
        client.query("a", START, END, deadline)
