from unittest.mock import MagicMock

from src.google_dtm_connector.client_api import GoogleDTMAPIClient


def _response(alerts, next_url=None):
    response = MagicMock()
    response.json.return_value = {"alerts": alerts}
    response.links = {"next": {"url": next_url}} if next_url else {}
    return response


def _client(*responses):
    client = GoogleDTMAPIClient(helper=MagicMock(), api_key="test-api-key")
    client.session = MagicMock()
    client.session.get.side_effect = responses
    return client


def test_get_dtm_alerts_sends_monitor_ids_with_other_filters():
    client = _client(_response([{"id": "1"}]))

    alerts = client.get_dtm_alerts(
        since_date="2026-01-01T00:00:00Z",
        alert_severity=["high"],
        alert_type=["Email"],
        monitor_ids=["monitorA", "monitorB"],
    )

    assert alerts == [{"id": "1"}]
    params = client.session.get.call_args.kwargs["params"]
    assert params["monitor_id"] == ["monitorA", "monitorB"]
    assert params["severity"] == ["high"]
    assert params["alert_type"] == ["Email"]


def test_get_dtm_alerts_without_monitor_ids_keeps_all_monitors():
    client = _client(_response([]))

    client.get_dtm_alerts(
        since_date="2026-01-01T00:00:00Z",
        alert_severity=[],
        alert_type=[],
        monitor_ids=[],
    )

    assert client.session.get.call_args.kwargs["params"]["monitor_id"] == []


def test_get_dtm_alerts_pagination_follows_next_link():
    next_url = "https://example.test/alerts?page=2&monitor_id=monitorA"
    client = _client(_response([{"id": "1"}], next_url), _response([{"id": "2"}]))

    alerts = client.get_dtm_alerts(
        since_date="2026-01-01T00:00:00Z",
        alert_severity=[],
        alert_type=[],
        monitor_ids=["monitorA"],
    )

    assert [a["id"] for a in alerts] == ["1", "2"]
    assert client.session.get.call_args_list[1].args[0] == next_url
