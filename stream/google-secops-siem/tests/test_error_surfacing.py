"""Tests for issue #8748.

A failure of the SecOps SIEM API, or a missing stream ID, must reach pycti so
that the stream stops without moving past the message and the failure is shown in
OpenCTI, instead of being logged and swallowed. An error that only concerns
one message is still skipped with a warning, and the stream goes on.
"""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import requests
from google.auth.exceptions import RefreshError
from secops_siem_connector import SecOpsSIEMConnector
from secops_siem_services import api_client
from secops_siem_services.api_client import SecOpsEntitiesClient

from tests.test_main import StubConnectorSettings

ENTITIES = [{"metadata": {"entity_type": "IP_ADDRESS"}}]

INDICATOR = {
    "id": "indicator--11111111-1111-4111-8111-111111111111",
    "type": "indicator",
    "pattern_type": "stix",
    "pattern": "[ipv4-addr:value = '198.51.100.42']",
}


@pytest.fixture
def helper():
    return MagicMock()


@pytest.fixture
def sleeps(monkeypatch):
    # The client sleeps between retries: never wait in tests, record the delays.
    delays = []
    monkeypatch.setattr(api_client.time, "sleep", delays.append)
    return delays


@pytest.fixture
def session(monkeypatch):
    session = MagicMock()
    monkeypatch.setattr(
        SecOpsEntitiesClient, "init_session", lambda self: session, raising=True
    )
    return session


@pytest.fixture
def client(helper, session, sleeps):
    return SecOpsEntitiesClient(helper, StubConnectorSettings().secops_siem)


@pytest.fixture
def connector(helper, session, sleeps):
    connector = SecOpsSIEMConnector(config=StubConnectorSettings(), helper=helper)
    connector.converter = MagicMock()
    connector.converter.create_udm_entities_from_indicator.return_value = ENTITIES
    return connector


def make_response(status_code):
    response = requests.Response()
    response.status_code = status_code
    response.reason = "Upstream said no"
    response.url = "https://us-chronicle.googleapis.com/v1alpha/entities:import"
    return response


def make_message(data, event="create"):
    return SimpleNamespace(event=event, data=json.dumps({"data": data}))


# SecOpsEntitiesClient.ingest


def test_ingest_returns_true_on_success(client, session):
    session.request.return_value = make_response(200)

    assert client.ingest(ENTITIES) is True


@pytest.mark.parametrize(
    "error",
    [
        requests.ConnectionError("connection refused"),
        requests.Timeout("read timed out"),
    ],
)
def test_ingest_raises_a_network_error(client, session, error):
    session.request.side_effect = error

    with pytest.raises(type(error), match=str(error)):
        client.ingest(ENTITIES)


def test_ingest_raises_when_the_credentials_cannot_be_refreshed(client, session):
    session.request.side_effect = RefreshError("invalid_grant")

    with pytest.raises(RefreshError, match="invalid_grant"):
        client.ingest(ENTITIES)


@pytest.mark.parametrize("status_code", [400, 401, 403, 404, 500, 503])
def test_ingest_raises_a_systemic_http_error(client, session, status_code):
    session.request.return_value = make_response(status_code)

    with pytest.raises(requests.HTTPError, match=str(status_code)):
        client.ingest(ENTITIES)
    assert session.request.call_count == 1


def test_ingest_raises_when_rate_limit_retries_are_exhausted(client, session, sleeps):
    session.request.return_value = make_response(429)

    with pytest.raises(requests.HTTPError, match="429"):
        client.ingest(ENTITIES)
    assert session.request.call_count == 4
    assert len(sleeps) == 4


@pytest.mark.parametrize("status_code", [413, 422])
def test_ingest_skips_entities_rejected_by_the_api(
    client, session, helper, status_code
):
    session.request.return_value = make_response(status_code)

    assert client.ingest(ENTITIES) is False
    helper.connector_logger.warning.assert_called_once()


# SecOpsSIEMConnector.process_message


@pytest.mark.parametrize("status_code", [400, 403])
def test_process_message_raises_an_api_error(connector, session, status_code):
    session.request.return_value = make_response(status_code)

    with pytest.raises(requests.HTTPError, match=str(status_code)):
        connector.process_message(make_message(INDICATOR))


def test_process_message_raises_a_network_error(connector, session):
    session.request.side_effect = requests.ConnectionError("connection refused")

    with pytest.raises(requests.ConnectionError, match="connection refused"):
        connector.process_message(make_message(INDICATOR))


def test_process_message_raises_a_missing_stream_id(connector, session):
    # The settings are frozen: replace them with the only field read here
    connector.config = SimpleNamespace(
        connector=SimpleNamespace(live_stream_id="ChangeMe")
    )

    with pytest.raises(ValueError, match="Missing stream ID"):
        connector.process_message(make_message(INDICATOR))
    session.request.assert_not_called()


def test_process_message_skips_an_unreadable_message(connector, session, helper):
    message = SimpleNamespace(event="create", data="{not json")

    connector.process_message(message)

    session.request.assert_not_called()
    helper.connector_logger.warning.assert_called_once()


def test_process_message_skips_a_conversion_error(connector, session, helper):
    connector.converter.create_udm_entities_from_indicator.side_effect = KeyError(
        "observable_values"
    )

    connector.process_message(make_message(INDICATOR))

    session.request.assert_not_called()
    helper.connector_logger.warning.assert_called()


@pytest.mark.parametrize("status_code", [413, 422])
def test_process_message_skips_entities_rejected_by_the_api(
    connector, session, helper, status_code
):
    session.request.return_value = make_response(status_code)

    connector.process_message(make_message(INDICATOR))

    # Logged once, by ingest(): no second warning from the connector
    helper.connector_logger.warning.assert_called_once()


def test_process_message_ingests_an_indicator(connector, session):
    session.request.return_value = make_response(200)

    connector.process_message(make_message(INDICATOR, event="update"))

    assert session.request.call_count == 1


def test_validate_json_keeps_the_cause(connector):
    with pytest.raises(json.JSONDecodeError) as exc_info:
        connector.validate_json(SimpleNamespace(data="{not json"))

    assert isinstance(exc_info.value.__cause__, json.JSONDecodeError)


# Reporting by pycti (only from the pycti version that reports the exceptions
# of stream callbacks with the ping)


@pytest.fixture
def stream_executor():
    # Mirrors the executor built in pycti's ListenStream.__init__ (opencti
    # af1b4ad606, client-python/pycti/connector/opencti_connector_helper.py):
    # keep both in sync if pycti changes how a stream callback is run.
    helper_module = pytest.importorskip("pycti.connector.opencti_connector_helper")
    if not hasattr(helper_module, "STREAM_CALLBACK_RE_RAISE_ABOVE_CRITICITY"):
        pytest.skip("This pycti does not report the stream callback exceptions")
    from pycti.connector.opencti_callback_executor import CallbackExecutor

    collector = MagicMock()
    executor = CallbackExecutor(
        collector,
        MagicMock(),
        MagicMock(),
        reset_on_each_run=False,
        raise_exceptions=True,
        re_raise_above_criticity=helper_module.STREAM_CALLBACK_RE_RAISE_ABOVE_CRITICITY,
        return_message_on_success=False,
    )
    return executor, collector


@pytest.mark.parametrize("status_code", [400, 403])
def test_pycti_reports_an_api_error_and_stops_the_stream(
    connector, session, stream_executor, status_code
):
    executor, collector = stream_executor
    session.request.return_value = make_response(status_code)
    message = make_message(INDICATOR)

    with pytest.raises(requests.HTTPError, match=str(status_code)):
        executor.execute(lambda: connector.process_message(message))

    reported = [
        error for call in collector.add_errors.call_args_list for error in call.args[0]
    ]
    assert len(reported) == 1
    assert str(status_code) in reported[0].message
