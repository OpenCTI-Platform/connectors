"""Tests for RecordedFutureClient: headers, error mapping, pagination, licence check."""

from unittest.mock import MagicMock, patch

import pytest
import requests
from connectors_sdk import (
    DataNotFoundError,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
)
from connectors_sdk.shared.recorded_future import (
    RECORDED_FUTURE_API_URL,
    RecordedFutureClient,
)
from pydantic import SecretStr

TOKEN = "rf-token-do-not-leak"


def _response(status_code=200, json_data=None, json_error=False):
    """Build a fake requests.Response."""
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.ok = 200 <= status_code < 400
    if json_error:
        resp.json.side_effect = requests.exceptions.JSONDecodeError("bad", "", 0)
    else:
        resp.json.return_value = json_data
    resp.text = "" if json_data is None and not json_error else "body"
    resp.headers = {"Content-Type": "application/json"}
    resp.content = resp.text.encode()
    return resp


def _page(results, total, returned=None, nested=False):
    returned = len(results) if returned is None else returned
    data = {"results": results} if nested else results
    return _response(
        200, {"counts": {"returned": returned, "total": total}, "data": data}
    )


@pytest.fixture
def client():
    """A client with retries disabled."""
    return RecordedFutureClient(
        token=SecretStr(TOKEN),
        connector_name="rf-test",
        connector_version="1.2.3",
        max_retries=0,
    )


class TestInit:
    def test_defaults_to_the_recorded_future_host(self, client):
        assert (
            client._base_url
            == RECORDED_FUTURE_API_URL
            == "https://api.recordedfuture.com"
        )

    def test_surrounding_whitespace_of_the_token_is_not_sent(self):
        client = RecordedFutureClient(
            token=SecretStr(f" {TOKEN}\n"), connector_name="x", connector_version="1"
        )

        assert client._session.headers["X-RFToken"] == TOKEN

    def test_token_and_user_agent_are_set_on_the_session(self, client):
        headers = client._session.headers
        assert headers["X-RFToken"] == TOKEN
        assert headers["User-Agent"] == "OpenCTI-rf-test/1.2.3"

    def test_no_network_call_at_init(self):
        with patch.object(RecordedFutureClient, "_raw_request") as raw:
            RecordedFutureClient(
                token=SecretStr(TOKEN), connector_name="x", connector_version="1"
            )
        raw.assert_not_called()


class TestGetAndPostJson:
    def test_get_json_returns_the_body(self, client):
        with patch.object(
            client, "_raw_request", return_value=_response(200, {"data": 1})
        ) as raw:
            body = client.get_json("/v2/ip/1.2.3.4", params={"fields": "risk"})

        assert body == {"data": 1}
        assert raw.call_args.args == ("GET", "/v2/ip/1.2.3.4")
        assert raw.call_args.kwargs["params"] == {"fields": "risk"}

    def test_post_json_sends_the_body(self, client):
        with patch.object(
            client, "_raw_request", return_value=_response(200, {"data": []})
        ) as raw:
            body = client.post_json("/links/search", json={"entities": ["x"]})

        assert body == {"data": []}
        assert raw.call_args.args == ("POST", "/links/search")
        assert raw.call_args.kwargs["json"] == {"entities": ["x"]}

    @pytest.mark.parametrize(
        ("status", "error_class", "code"),
        [
            (401, ProviderApiAuthenticationError, "api.authentication"),
            (403, ProviderApiAuthorizationError, "api.authorization"),
            (404, DataNotFoundError, "data.not_found"),
            (429, ProviderApiRateLimitError, "api.rate_limit"),
            (500, ProviderApiServerError, "api.server"),
            (400, ProviderApiInvalidResponseError, "api.invalid_response"),
        ],
    )
    def test_http_errors_are_mapped(self, client, status, error_class, code):
        with patch.object(client, "_raw_request", return_value=_response(status)):
            with pytest.raises(error_class) as exc_info:
                client.get_json("/v2/ip/1.2.3.4")

        assert exc_info.value.code == code
        assert TOKEN not in str(exc_info.value)

    def test_401_and_403_name_the_token_and_the_licence(self, client):
        with patch.object(client, "_raw_request", return_value=_response(401)):
            with pytest.raises(ProviderApiAuthenticationError) as auth:
                client.get_json("/x")
        with patch.object(client, "_raw_request", return_value=_response(403)):
            with pytest.raises(ProviderApiAuthorizationError) as forbidden:
                client.get_json("/x")

        assert "API token" in str(auth.value)
        assert "API token" in str(forbidden.value)
        assert "licence" in str(forbidden.value)

    def test_malformed_json_is_an_invalid_response(self, client):
        with patch.object(
            client, "_raw_request", return_value=_response(200, json_error=True)
        ):
            with pytest.raises(ProviderApiInvalidResponseError) as exc_info:
                client.get_json("/x")

        assert "not valid JSON" in str(exc_info.value)

    def test_non_json_body_is_an_invalid_response(self, client):
        with patch.object(client, "_raw_request", return_value=_response(204)):
            with pytest.raises(ProviderApiInvalidResponseError):
                client.get_json("/x")

    @pytest.mark.parametrize(
        ("error", "error_class"),
        [
            (requests.exceptions.ReadTimeout("t"), ProviderApiTimeoutError),
            (requests.exceptions.ConnectionError("c"), ProviderApiConnectionError),
        ],
    )
    def test_network_errors_are_mapped(self, client, error, error_class):
        with patch.object(client, "_raw_request", side_effect=error):
            with pytest.raises(error_class):
                client.get_json("/x")


class TestHasModule:
    def test_true_when_the_module_answers(self, client):
        with patch.object(client, "_raw_request", return_value=_response(200)) as raw:
            assert client.has_module("vulnerability") is True

        assert raw.call_args.args == ("HEAD", "/v2/vulnerability/risklist")

    def test_false_on_403(self, client):
        with patch.object(client, "_raw_request", return_value=_response(403)):
            assert client.has_module("vulnerability") is False

    def test_a_rejected_token_is_not_a_missing_module(self, client):
        with patch.object(client, "_raw_request", return_value=_response(401)):
            with pytest.raises(ProviderApiAuthenticationError):
                client.has_module("vulnerability")

    def test_other_errors_are_mapped(self, client):
        with patch.object(client, "_raw_request", return_value=_response(500)):
            with pytest.raises(ProviderApiServerError):
                client.has_module("vulnerability")

    def test_network_error_is_mapped(self, client):
        with patch.object(
            client, "_raw_request", side_effect=requests.exceptions.ConnectionError()
        ):
            with pytest.raises(ProviderApiConnectionError):
                client.has_module("vulnerability")


class TestPaginate:
    def test_follows_from_until_total(self, client):
        pages = [_page(["a", "b"], total=3), _page(["c"], total=3)]
        with patch.object(client, "_raw_request", side_effect=pages) as raw:
            result = list(client.paginate("/v2/alert/search", params={"q": 1}, limit=2))

        assert result == [["a", "b"], ["c"]]
        assert [c.kwargs["params"] for c in raw.call_args_list] == [
            {"q": 1, "from": 0, "limit": 2},
            {"q": 1, "from": 2, "limit": 2},
        ]

    def test_reads_data_results_when_data_is_an_object(self, client):
        with patch.object(
            client, "_raw_request", return_value=_page(["a"], total=1, nested=True)
        ):
            assert list(client.paginate("/v2/alert/rule")) == [["a"]]

    def test_empty_result_yields_nothing(self, client):
        with patch.object(client, "_raw_request", return_value=_page([], total=0)):
            assert list(client.paginate("/x")) == []

    def test_empty_page_before_the_end_is_refused(self, client):
        with patch.object(client, "_raw_request", return_value=_page([], total=5)):
            with pytest.raises(ProviderApiInvalidResponseError) as exc_info:
                list(client.paginate("/x"))

        assert "empty page" in str(exc_info.value)

    @pytest.mark.parametrize(
        "body",
        [
            {"data": []},
            {"counts": {"returned": 0, "total": 0}},
            {"counts": {"returned": "1", "total": 1}, "data": []},
            {"counts": {"returned": True, "total": 1}, "data": []},
            {"counts": {"returned": 1, "total": None}, "data": []},
            {"counts": {"returned": 1, "total": True}, "data": []},
            {"counts": {"returned": 1, "total": 1}, "data": {"results": "no"}},
            ["not", "an", "object"],
        ],
    )
    def test_unexpected_page_is_refused(self, client, body):
        with patch.object(client, "_raw_request", return_value=_response(200, body)):
            with pytest.raises(ProviderApiInvalidResponseError) as exc_info:
                list(client.paginate("/x"))

        assert "unexpected page" in str(exc_info.value)
