from unittest.mock import MagicMock
from urllib.parse import unquote

import requests
from connector.connector import ElasticHuntConnector
from connector.elastic import (
    ElasticHuntClient,
    HuntValue,
    build_discover_link,
    build_value_kql,
)

START = "2026-12-01T00:00:00.000Z"
END = "2026-12-08T00:00:00.000Z"


def _seen(events: int, hosts: list[tuple[str, int]]):
    return {
        "hits": {
            "total": {"value": events},
            "hits": [
                {
                    "_index": "logs-a",
                    "_id": "e1",
                    "_source": {
                        "@timestamp": "2026-12-07T10:00:00.000Z",
                        "host": {"name": hosts[0][0]},
                        "destination": {"ip": "185.220.101.34"},
                        "process": {"name": "rundll32.exe"},
                    },
                }
            ],
        },
        "aggregations": {
            "hosts": {"buckets": [{"key": h, "doc_count": c} for h, c in hosts]},
            "hosts_count": {"value": len(hosts)},
            "first_seen": {"value_as_string": "2026-12-02T10:00:00.000Z"},
            "last_seen": {"value_as_string": "2026-12-07T10:00:00.000Z"},
        },
    }


def _not_seen():
    return {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}


def _client(connector_settings, responses):
    session = MagicMock()
    session.headers = {}
    session.post.return_value.json.return_value = {"responses": responses}
    return ElasticHuntClient(connector_settings.elastic_hunt, session=session), session


def test_kql_should_escape_quotes_and_backslashes():
    assert (
        build_value_kql(["url.full", "url.original"], 'http://x/"a\\b')
        == 'url.full : "http://x/\\"a\\\\b" or url.original : "http://x/\\"a\\\\b"'
    )


def test_discover_link_should_carry_the_period_and_the_query():
    link = build_discover_link("http://kibana:5601/", 'url.full : "it\'s!"', START, END)
    decoded = unquote(link)
    assert link.startswith("http://kibana:5601/app/discover#/?_g=")
    assert f"(time:(from:'{START}',to:'{END}'))" in decoded
    assert "query:'url.full : \"it!'s!!\"'" in decoded
    assert build_discover_link(None, "q", START, END) is None


def test_hunt_should_keep_seen_not_seen_and_unsupported_apart(connector_settings):
    client, session = _client(
        connector_settings, [_seen(42, [("srv-01", 30), ("srv-02", 12)]), _not_seen()]
    )
    values = [
        HuntValue("ipv4", "185.220.101.34"),
        HuntValue("domain", "c2.example"),
        HuntValue("email", "a@b.c"),
    ]
    report = client.hunt(values, START, END)
    assert session.post.call_count == 1
    assert (report.searched, report.unsupported, report.failed_values) == (2, 1, [])
    assert [search["value"] for search in report.searches] == [
        "185.220.101.34",
        "c2.example",
    ]
    assert len(report.matches) == 1
    match = report.matches[0]
    assert match["events_count"] == 42
    assert match["hosts"] == ["srv-01", "srv-02"]
    assert match["host_events"][0] == {"host": "srv-01", "count": 30}
    assert match["evidences"][0]["host"] == "srv-01"
    assert "process.name: rundll32.exe" in match["evidences"][0]["summary"]


def test_hunt_should_report_a_failed_value_without_failing_the_others(
    connector_settings,
):
    client, _ = _client(
        connector_settings, [{"error": {"type": "boom"}}, _seen(1, [("wks", 1)])]
    )
    report = client.hunt(
        [HuntValue("ipv4", "1.2.3.4"), HuntValue("sha256", "ab" * 32)], START, END
    )
    assert report.failed_values == ["ipv4:1.2.3.4"]
    assert report.searched == 1
    assert len(report.matches) == 1


def test_hunt_should_fail_every_value_when_elastic_cannot_be_reached(
    connector_settings,
):
    client, session = _client(connector_settings, [])
    session.post.side_effect = requests.ConnectionError("refused")
    report = client.hunt([HuntValue("ipv4", "1.2.3.4")], START, END)
    assert report.failed_values == ["ipv4:1.2.3.4"]
    assert report.searched == 0
    assert report.errors == ["refused"]


def test_connector_should_report_to_opencti(connector_settings):
    client, _ = _client(connector_settings, [_seen(3, [("wks", 3)])])
    helper = MagicMock()
    helper.connector_id = "connector-id"
    connector = ElasticHuntConnector(connector_settings, helper, client)
    message = connector.process_message(
        {
            "event_type": "INTERNAL_HUNT",
            "hunt_id": "hunt-1",
            "values": [{"kind": "ipv4", "value": "1.2.3.4"}],
            "period": {"start": START, "end": END, "days": 7},
        }
    )
    assert message.startswith("1 value(s) searched, 1 seen")
    _, variables = helper.api.query.call_args.args
    assert variables["id"] == "hunt-1"
    report = variables["input"]
    assert report["source_id"] == "connector-id"
    assert report["status"] == "completed"
    assert report["retention_days"] == 14
    assert report["index"] == "logs-*"
    assert report["fields"][0]["kind"] == "ipv4"
    assert report["link"].startswith("http://kibana:5601/app/discover")
    assert report["matches"][0]["events_count"] == 3


def test_connector_should_report_failed_when_nothing_could_be_searched(
    connector_settings,
):
    client, session = _client(connector_settings, [])
    session.post.side_effect = requests.ConnectionError("refused")
    helper = MagicMock()
    connector = ElasticHuntConnector(connector_settings, helper, client)
    connector.process_message(
        {
            "hunt_id": "hunt-1",
            "values": [{"kind": "ipv4", "value": "1.2.3.4"}],
            "period": {"start": START, "end": END, "days": 7},
        }
    )
    report = helper.api.query.call_args.args[1]["input"]
    assert report["status"] == "failed"
    assert report["error"] == "refused"
