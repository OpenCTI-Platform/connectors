from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock
from urllib.parse import parse_qs, urlsplit

import pytest
from conftest import FALCON, settings_of
from connector import LogScaleHuntConnector
from connector.client import QueryResult
from connectors_sdk import ConfigValidationError

END = datetime(2026, 12, 24, tzinfo=timezone.utc)
FIRST, LAST = "1797552000000", "1797638400000"


def rows(*events, aggregate=True, warnings=()):
    return QueryResult(list(events), aggregate, False, list(warnings))


def group(host="HOST-1", events="2", **values):
    return {
        "_opencti_value0": "",
        **values,
        "_opencti_host": host,
        "_opencti_events": events,
        "_opencti_first": FIRST,
        "_opencti_last": LAST,
    }


EVENT = {
    "@id": "e1",
    "@timestamp": 1797638400000,
    "#repo": "base_sensor",
    "ComputerName": "HOST-1",
    "ImageFileName": "x.exe",
    "aid": "hidden",
}


class Hunt:
    """Runs a hunt on a client that gives the prepared answers, in order."""

    def __init__(self, settings, *answers):
        self.helper = MagicMock(connector_id="c", work_id="w")
        self.client = MagicMock()
        self.client.query.side_effect = answers
        self.connector = LogScaleHuntConnector(settings, self.helper, self.client)

    def run(self, values=(), rules=(), mode="run", events_per_query=100):
        self.connector.process_message(
            {
                "mode": mode,
                "run_id": "run",
                "values": [{"kind": kind, "value": value} for kind, value in values],
                "rules": [
                    {"id": str(i), "language": language, "content": text, "query": text}
                    for i, (language, text) in enumerate(rules)
                ],
                "period": {
                    "start": (END - timedelta(days=7)).isoformat(),
                    "end": END.isoformat(),
                    "days": 7,
                },
                "limits": {"events_per_query": events_per_query},
            }
        )
        self.report = self.helper.api.query.call_args.args[1]["input"]
        return self.report["items"]

    @property
    def queries(self):
        return [call.args[0] for call in self.client.query.call_args_list]


def test_values(falcon):
    hunt = Hunt(
        falcon,
        rows(
            group(_opencti_value0="10.0.0.1", _opencti_value2="10.0.0.2"),
            group("host-2", "5", _opencti_value1="10.0.0.1"),
        ),
        rows(EVENT, aggregate=False),
        rows(aggregate=False),
    )
    first, second, third = hunt.run(
        [("ipv4", "10.0.0.1"), ("ipv4", "10.0.0.2"), ("ipv4", "10.0.0.3")]
    )
    # An event that holds two values of the hunt counts for both.
    assert (first["events_count"], first["hosts"]) == (7, ["host-2", "HOST-1"])
    assert (second["events_count"], second["hosts_count"]) == (2, 1)
    assert (third["status"], third["events_count"]) == ("searched", 0)
    assert first["first_seen"] == "2026-12-18T00:00:00+00:00"
    assert first["examples"] == [
        {
            "timestamp": "2026-12-19T00:00:00+00:00",
            "host": "HOST-1",
            "index": "base_sensor",
            "event_id": "e1",
            "summary": "ImageFileName: x.exe",
        }
    ]
    assert third["query"].startswith(r"RemoteAddressIP4 = /^(?:10\.0\.0\.3)$/i or ")
    assert hunt.report["retention_days"] == 7


def test_two_spellings_of_a_value_get_the_same_answer(falcon):
    hunt = Hunt(falcon, rows(group(_opencti_value0="ab")), *[rows()] * 2)
    items = hunt.run([("md5", "AB"), ("md5", "ab")])
    assert [item["events_count"] for item in items] == [2, 2]


def test_a_full_answer_is_searched_again_in_halves(falcon):
    """LogScale leaves rows out without a word: a value left out is not "not seen"."""
    full = rows(group(_opencti_value0="a"), group("H2", _opencti_value0="a"))
    hunt = Hunt(falcon, full, full, rows(), rows(aggregate=False))
    first, second = hunt.run([("md5", "a"), ("md5", "b")], events_per_query=2)
    assert (first["status"], first["events_count"]) == ("limit_reached", 4)
    assert (second["status"], second["events_count"]) == ("searched", 0)


def test_a_warning_makes_the_search_incomplete(falcon):
    hunt = Hunt(falcon, rows(warnings=["Some segments were not searched"]))
    (item,) = hunt.run([("md5", "a")])
    assert item["status"] == "limit_reached"
    assert "not searched" in item["error"]


def test_a_value_that_cannot_be_searched_failed(falcon):
    hunt = Hunt(falcon, rows())
    items = hunt.run([("domain", "a.com"), ("domain", "b\n.com")])
    assert {i["value"]: i["status"] for i in items} == {
        "a.com": "searched",
        "b\n.com": "failed",
    }


class TestRules:
    def test_events(self, falcon):
        hunt = Hunt(
            falcon, rows(EVENT, aggregate=False), rows(group(), group("H2", "3"))
        )
        (item,) = hunt.run(rules=[("logscale", "a=1 // note")])
        assert hunt.queries[0] == "a=1 // note"  # as it was approved
        assert hunt.queries[1].startswith("a=1 // note\n| ")
        assert (item["events_count"], item["hosts_count"]) == (5, 2)
        assert item["query"] == "a=1 // note"
        assert len(item["examples"]) == 1

    def test_nothing(self, falcon):
        hunt = Hunt(falcon, rows(aggregate=False))
        (item,) = hunt.run(rules=[("sigma", "a=1")])
        assert (item["status"], item["events_count"]) == ("searched", 0)
        assert len(hunt.queries) == 1

    def test_aggregate(self, falcon):
        """Its rows are the results. They have no date."""
        hunt = Hunt(falcon, rows({"ComputerName": "H", "_count": "4"}))
        (item,) = hunt.run(rules=[("logscale", "a | groupBy(ComputerName)")])
        assert (item["events_count"], item["hosts"]) == (1, ["H"])
        assert item["first_seen"] is None
        assert item["examples"][0]["summary"] == "ComputerName: H · _count: 4"

    def test_a_count_of_zero_is_not_seen(self, falcon):
        hunt = Hunt(falcon, rows({"_count": "0"}))
        (item,) = hunt.run(rules=[("logscale", "a | count()")])
        assert (item["status"], item["events_count"]) == ("searched", 0)


def sigma(detection, category="process_creation"):
    return (
        f"title: t\nlogsource:\n  category: {category}\n  product: windows\n"
        f"detection:\n  a:\n    {detection}\n  condition: a\n"
    )


class TestSigma:
    @pytest.mark.parametrize("pipeline", ["crowdstrike_falcon", "crowdstrike_fdr"])
    @pytest.mark.parametrize(
        "rule, expected",
        [
            (sigma("Image|endswith: '\\x.exe'"), r"ImageFileName=/\\x\.exe$/i"),
            (sigma("Image|cased|endswith: 'X.exe'"), r"ImageFileName=/X\.exe$/"),
            (sigma("User|cased: 'A'"), "UserName=/^A$/"),
            (sigma("- 'word'"), " /word/i"),
            (
                sigma("DestinationIp|cidr: '10.0.0.0/8'", "network_connection"),
                '| cidr(RemoteAddressIP4, subnet="10.0.0.0/8")',
            ),
        ],
    )
    def test_translation(self, pipeline, rule, expected):
        hunt = Hunt(settings_of({**FALCON, "sigma_pipeline": pipeline}))
        (item,) = hunt.run(rules=[("sigma", rule)], mode="prepare")
        assert item["query"].endswith(expected)
        assert hunt.queries == []

    @pytest.mark.parametrize(
        "rule, error",
        [
            ("title: x", "not valid"),
            (f"{sigma('Image: a')}---\n{sigma('Image: b')}", "holds 2"),
            (sigma("CommandLine|fieldref: Image"), "cannot be translated"),
        ],
    )
    def test_refused(self, falcon, rule, error):
        (item,) = Hunt(falcon).run(rules=[("sigma", rule)], mode="prepare")
        assert item["status"] == "failed"
        assert error in item["error"]

    def test_mapping(self, tmp_path: Path):
        """The mapping of the customer comes after the pipeline of the platform."""
        mapping = tmp_path / "mapping.yml"
        mapping.write_text(
            "name: mine\npriority: 10\ntransformations:\n"
            "  - id: user\n    type: field_name_mapping\n    mapping:\n"
            "      ImageFileName: my_image\n"
        )
        hunt = Hunt(settings_of({**FALCON, "sigma_mapping": str(mapping)}))
        for _ in range(2):  # a rule does not change the translation of the next
            (item,) = hunt.run(rules=[("sigma", sigma("Image: 'a'"))], mode="prepare")
            assert item["query"].endswith(" my_image=/^a$/i")

    @pytest.mark.parametrize("content", [None, "transformations: 3", "a: [", "- a"])
    def test_a_wrong_mapping_stops_the_connector(self, tmp_path: Path, content):
        mapping = tmp_path / "mapping.yml"
        if content is not None:
            mapping.write_text(content)
        with pytest.raises(ConfigValidationError, match="mapping"):
            Hunt(settings_of({**FALCON, "sigma_mapping": str(mapping)}))


def test_link_to_logscale(logscale):
    hunt = Hunt(logscale, rows())
    (item,) = hunt.run([("md5", "a")])
    link = urlsplit(item["link"])
    assert f"{link.netloc}{link.path}" == "logscale.example/my%20repo/search"
    assert parse_qs(link.query)["query"] == [item["query"]]
    assert parse_qs(link.query)["end"] == ["1798070400000"]
