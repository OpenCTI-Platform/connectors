import base64
import json
from datetime import datetime, timedelta
from unittest.mock import MagicMock

import pytest
import requests
from connector import ConnectorSettings, ReportHub
from connector.connector import MAX_REPORT_RETRIES
from connectors_sdk import (
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)

TODAY = datetime.now().strftime("%Y%m%d")
YESTERDAY = (datetime.now() - timedelta(days=1)).strftime("%Y%m%d")


def bundle(report_id, objects=()):
    now = "2026-12-31T00:00:00.000Z"
    author = "identity--7b82b010-b1c0-4dae-981f-7756374a17df"
    return {
        "type": "bundle",
        "id": "bundle--7b82b010-b1c0-4dae-981f-7756374a17da",
        "objects": [
            {
                "type": "report",
                "spec_version": "2.1",
                "id": "report--7b82b010-b1c0-4dae-981f-7756374a17d0",
                "created": now,
                "modified": now,
                "name": report_id,
                "published": now,
                "labels": ["keep_me", "drop-me"],
                "object_refs": [author, *(item["id"] for item in objects)],
            },
            *objects,
        ],
    }


class FakeApi:
    """RST Cloud API: `broken` maps (report id, format) to a status code,
    `hashes` maps a report id to its content hash, `objects` are added to the
    STIX bundle of every report."""

    def __init__(
        self, reports, broken=None, hashes=None, objects=(), empty_files=False
    ):
        self.reports = reports
        self.hashes = hashes or {}
        self.broken = broken or {}
        self.objects = objects
        self.empty_files = empty_files
        self.calls = []

    def __call__(self, url, headers, params, timeout, proxies):
        self.proxies = proxies
        response = requests.Response()
        response.status_code = 200
        report_id, file_format = params.get("id"), params.get("format")
        self.calls.append((report_id or params["date"], file_format))
        if report_id is None:
            content = [
                (
                    {"id": item, "content_hash": self.hashes[item]}
                    if item in self.hashes
                    else {"id": item}
                )
                for item in self.reports
            ]
            response._content = json.dumps(content).encode()
            response.status_code = self.broken.get("list", 200)
        elif (report_id, file_format) in self.broken:
            response.status_code = self.broken[(report_id, file_format)]
            response._content = b"{}"
        elif file_format == "stix":
            response._content = json.dumps(bundle(report_id, self.objects)).encode()
        elif self.empty_files:
            response._content = b""
        else:
            response._content = f"{report_id} {file_format}".encode()
        return response


@pytest.fixture
def make(monkeypatch):
    def _make(api, state=None, **rst_config):
        class Settings(ConnectorSettings):
            @classmethod
            def _load_config_dict(cls, _, handler):
                return handler(
                    {
                        "opencti": {"url": "http://localhost:8080", "token": "t"},
                        "connector": {},
                        "rst_report_hub": {
                            "api_key": "k",
                            "retry_attempts": 1,
                            "retry_delay": 0,
                            **rst_config,
                        },
                    }
                )

        helper = MagicMock()
        store = {"state": state}
        helper.get_state.side_effect = lambda: store["state"]
        helper.set_state.side_effect = lambda value: store.update(state=value)
        monkeypatch.setattr("connector.connector.requests.get", api)
        connector = ReportHub(Settings(), helper)
        return connector, helper, store

    return _make


def sent_reports(helper):
    calls = helper.send_stix2_bundle.call_args_list
    return [json.loads(call.kwargs["bundle"])["objects"][0] for call in calls]


@pytest.mark.parametrize(
    "report_files, broken, expected",
    [
        (None, {}, ["pdf"]),
        ("md", {}, ["md"]),
        ("pdf, MD", {}, ["pdf", "md"]),
        ("md", {("r", "md"): 404}, []),
        ("pdf,md", {("r", "md"): 404}, ["pdf"]),
        ("pdf,md", {("r", "md"): 500}, ["pdf"]),
        ("pdf", {("r", "pdf"): 404}, []),
        ("docx", {}, ["pdf"]),
    ],
)
def test_attached_files(make, report_files, broken, expected):
    config = {"report_files": report_files} if report_files else {}
    connector, helper, _ = make(FakeApi(["r"], broken), **config)
    connector._fetch_and_process_data()

    files = sent_reports(helper)[0].get("x_opencti_files", [])
    assert [item["name"] for item in files] == [f"r.{item}" for item in expected]
    assert all(item["no_trigger_import"] is True for item in files)
    for item in files:
        assert base64.b64decode(item["data"]) == item["name"].replace(".", " ").encode()


def test_files_can_trigger_import(make):
    connector, helper, _ = make(FakeApi(["r"]), no_file_trigger_import=False)
    connector._fetch_and_process_data()
    files = sent_reports(helper)[0]["x_opencti_files"]
    assert files[0]["no_trigger_import"] is False


def test_disabled_labels_accept_hyphens(make):
    connector, helper, _ = make(FakeApi(["r"]), report_labels_disabled="drop-me, x")
    connector._fetch_and_process_data()
    assert sent_reports(helper)[0]["labels"] == ["keep_me"]


def test_report_without_hash_is_imported_again_the_next_day(make):
    """The API lists the reports changed on the day before too, so a correction
    made after the import of a report is picked up the next day."""
    state = {"import_date": YESTERDAY, "imported_reports": ["a"]}
    connector, helper, store = make(FakeApi(["a"]), state)
    connector._fetch_and_process_data()
    assert sent_reports(helper) == []
    assert store["state"]["import_date"] == TODAY

    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["a"]


def test_failed_report_of_a_past_day_is_retried(make):
    api = FakeApi(["a", "b", "c"], {("b", "stix"): 500})
    connector, helper, store = make(api, {"import_date": YESTERDAY, "report_count": 0})
    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["a", "c"]
    assert store["state"] == {
        "import_date": TODAY,
        "imported_reports": {},
        "incomplete_reports": [],
        "failed_reports": {"b": 1},
    }

    # the next day has no new reports, only the failed one is imported
    api.broken = {}
    api.reports = []
    helper.send_stix2_bundle.reset_mock()
    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["b"]
    assert store["state"]["failed_reports"] == {}


def test_failed_send_is_retried_and_work_is_in_error(make):
    connector, helper, store = make(FakeApi(["a", "b"]))
    helper.send_stix2_bundle.side_effect = [ValueError("queue"), None]
    connector._fetch_and_process_data()
    assert store["state"]["failed_reports"] == {"a": 1}
    works = helper.api.work.to_processed.call_args_list
    assert [call.kwargs.get("in_error", False) for call in works] == [True, False]


def test_broken_report_is_given_up(make):
    api = FakeApi([], {("a", "stix"): 500})
    state = {
        "import_date": TODAY,
        "report_count": 0,
        "failed_reports": {"a": MAX_REPORT_RETRIES},
    }
    connector, _, store = make(api, state)
    connector._fetch_and_process_data()
    assert store["state"]["failed_reports"] == {}


@pytest.mark.parametrize(
    "status, attempts, code",
    [
        (503, 3, "api.server"),
        (429, 3, "api.rate_limit"),
        (401, 1, "api.authentication"),
        (403, 1, "api.authorization"),
    ],
)
def test_run_fails_when_the_list_cannot_be_read(make, status, attempts, code):
    state = {"import_date": YESTERDAY}
    api = FakeApi(["a"], {"list": status})
    connector, helper, store = make(api, state, retry_attempts=3)
    with pytest.raises(ProviderApiError) as error:
        connector._fetch_and_process_data()
    assert error.value.code == code
    assert len(api.calls) == attempts
    assert store["state"] is state
    helper.send_stix2_bundle.assert_not_called()


def test_day_without_reports_is_skipped(make):
    state = {"import_date": YESTERDAY, "report_count": 0}
    connector, _, store = make(FakeApi([], {"list": 404}), state)
    connector._fetch_and_process_data()
    assert store["state"]["import_date"] == TODAY


@pytest.mark.parametrize(
    "state",
    [
        {"import_date": TODAY, "imported_reports": ["a"]},
        # saved by an older version of the connector
        {"import_date": TODAY, "report_count": 1},
    ],
)
def test_only_new_reports_of_today_are_imported(make, state):
    api = FakeApi(["a"])
    connector, helper, store = make(api, state)
    connector._fetch_and_process_data()
    helper.send_stix2_bundle.assert_not_called()

    api.reports = ["a", "b"]
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["b"]
    assert store["state"]["imported_reports"] == {"a": None, "b": None}


def test_only_changed_reports_are_imported_again(make):
    api = FakeApi(["a", "b"], hashes={"a": "1", "b": "1"})
    connector, helper, store = make(api, {"import_date": TODAY})
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["a", "b"]
    assert store["state"]["imported_reports"] == {"a": "1", "b": "1"}

    # corrected on the same day
    api.hashes["a"] = "2"
    helper.send_stix2_bundle.reset_mock()
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["a"]


def test_hashes_are_kept_for_the_next_day(make):
    state = {"import_date": YESTERDAY, "imported_reports": {"old": "1", "a": "1"}}
    api = FakeApi(["a", "b"], hashes={"a": "1", "b": "1"})
    connector, helper, store = make(api, state)
    connector._fetch_and_process_data()
    assert store["state"]["import_date"] == TODAY
    # reports which are no longer in the list are forgotten
    assert store["state"]["imported_reports"] == {"a": "1", "b": "1"}

    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["b"]

    # the API no longer returns the hash
    api.hashes = {}
    helper.send_stix2_bundle.reset_mock()
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert [item["name"] for item in sent_reports(helper)] == ["a", "b"]


@pytest.mark.parametrize("status", [404, 500])
def test_report_with_a_missing_file_is_imported_again_the_next_day(make, status):
    api = FakeApi(["a"], {("a", "pdf"): status}, {"a": "1"})
    connector, helper, store = make(api, {"import_date": YESTERDAY})
    connector._fetch_and_process_data()
    api.broken = {}
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    sent = sent_reports(helper)
    assert [len(item.get("x_opencti_files", [])) for item in sent] == [0, 1]
    assert store["state"]["imported_reports"] == {"a": "1"}


def test_correction_of_a_report_with_a_missing_file_is_imported(make):
    """The correction is imported on the next run, not only on the next day."""
    api = FakeApi(["a"], {("a", "pdf"): 404}, {"a": "1"})
    connector, helper, store = make(api, {"import_date": TODAY})
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert len(sent_reports(helper)) == 1
    assert store["state"]["incomplete_reports"] == ["a"]

    api.hashes["a"] = "2"
    api.broken = {}
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert len(sent_reports(helper)) == 2
    assert store["state"]["imported_reports"] == {"a": "2"}
    assert store["state"]["incomplete_reports"] == []


def test_exhausted_report_is_tried_again_only_if_it_changes(make):
    api = FakeApi(["a"], {("a", "stix"): 500}, {"a": "1"})
    state = {"import_date": YESTERDAY, "failed_reports": {"a": MAX_REPORT_RETRIES}}
    connector, helper, store = make(api, state)
    connector._fetch_and_process_data()
    assert store["state"]["import_date"] == TODAY
    assert store["state"]["failed_reports"] == {}

    # still in the list of the next day
    api.calls.clear()
    connector._fetch_and_process_data()
    assert ("a", "stix") not in api.calls

    api.hashes["a"] = "2"
    api.broken = {}
    connector._fetch_and_process_data()
    assert len(sent_reports(helper)) == 1


def test_hash_is_saved_only_after_the_import(make):
    api = FakeApi(["a"], {("a", "stix"): 500}, {"a": "1"})
    connector, helper, store = make(api, {"import_date": TODAY})
    connector._fetch_and_process_data()
    assert store["state"]["imported_reports"] == {"a": None}
    assert store["state"]["failed_reports"] == {"a": 1}

    api.broken = {}
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert len(sent_reports(helper)) == 1
    assert store["state"]["imported_reports"] == {"a": "1"}
    assert store["state"]["failed_reports"] == {}


def test_list_of_ids_from_an_older_version_is_read(make):
    """The hash of the imported version is not known, so the reports are
    imported once more the next day."""
    state = {"import_date": YESTERDAY, "imported_reports": ["a"]}
    connector, helper, _ = make(FakeApi(["a"], hashes={"a": "1"}), state)
    connector._fetch_and_process_data()
    assert sent_reports(helper) == []
    connector._fetch_and_process_data()
    connector._fetch_and_process_data()
    assert len(sent_reports(helper)) == 1


def test_first_run_starts_seven_days_ago(make):
    api = FakeApi([])
    connector, _, _ = make(api)
    connector._fetch_and_process_data()
    start = (datetime.today() - timedelta(days=7)).strftime("%Y%m%d")
    assert api.calls[0] == (start, None)


@pytest.mark.parametrize(
    "proxy, expected",
    [
        (None, None),
        ("", None),
        ("http://p:1", {"http": "http://p:1", "https": "http://p:1"}),
    ],
)
def test_proxy(make, proxy, expected):
    """Without the setting nothing is passed, so the environment is used."""
    api = FakeApi(["r"])
    connector, _, _ = make(api, proxy=proxy)
    connector._fetch_and_process_data()
    assert api.proxies == expected


def stix_id(object_type, number):
    return f"{object_type}--7b82b010-b1c0-4dae-981f-{number:012d}"


def indicator(number, observable_type, pattern):
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": stix_id("indicator", number),
        "created": "2026-12-31T00:00:00.000Z",
        "modified": "2026-12-31T00:00:00.000Z",
        "valid_from": "2026-12-31T00:00:00Z",
        "pattern_type": "stix",
        "pattern": pattern,
        "labels": ["c2"],
        "x_opencti_score": 50,
        "x_opencti_main_observable_type": observable_type,
    }


def attack_pattern(number, **extra):
    return {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": stix_id("attack-pattern", number),
        "created": "2026-12-31T00:00:00.000Z",
        "modified": "2026-12-31T00:00:00.000Z",
        "name": f"TTP {number}",
        **extra,
    }


def relationship(number, relationship_type, source, target):
    return {
        "type": "relationship",
        "spec_version": "2.1",
        "id": stix_id("relationship", number),
        "created": "2026-12-31T00:00:00.000Z",
        "modified": "2026-12-31T00:00:00.000Z",
        "relationship_type": relationship_type,
        "source_ref": source["id"],
        "target_ref": target["id"],
    }


def sent_objects(helper):
    """The objects of the only bundle sent, as {id: object}."""
    helper.send_stix2_bundle.assert_called_once()
    content = json.loads(helper.send_stix2_bundle.call_args.kwargs["bundle"])
    return {item["id"]: item for item in content["objects"]}


@pytest.mark.parametrize(
    "observable_type, pattern, expected",
    [
        ("IPv4-Addr", "[ipv4-addr:value = '192.0.2.1']", {"value": "192.0.2.1"}),
        ("Domain-Name", "[domain-name:value = 'a.test']", {"value": "a.test"}),
        ("Url", "[url:value = 'http://a.test/x']", {"value": "http://a.test/x"}),
        ("Email-Addr", "[email-addr:value = 'a@a.test']", {"value": "a@a.test"}),
        (
            "StixFile",
            f"[file:hashes.MD5 = '{'a' * 32}' OR file:hashes.'SHA-256' = '{'b' * 64}']",
            {"hashes": {"MD5": "a" * 32, "SHA-256": "b" * 64}},
        ),
    ],
)
def test_observables_are_created(make, observable_type, pattern, expected):
    source = indicator(1, observable_type, pattern)
    connector, helper, _ = make(
        FakeApi(["r"], objects=[source]), create_observables=True
    )
    connector._fetch_and_process_data()

    objects = sent_objects(helper)
    (based_on,) = [item for item in objects.values() if item["type"] == "relationship"]
    assert based_on["relationship_type"] == "based-on"
    assert based_on["source_ref"] == source["id"]
    observable = objects[based_on["target_ref"]]
    assert {key: observable[key] for key in expected} == expected
    assert observable["x_opencti_score"] == 50
    assert observable["x_opencti_labels"] == ["c2"]
    (report,) = [item for item in objects.values() if item["type"] == "report"]
    assert {based_on["id"], observable["id"], source["id"]} <= set(
        report["object_refs"]
    )


def test_indicator_without_supported_observable_is_kept(make):
    source = indicator(1, "Mutex", "[mutex:name = 'x']")
    connector, helper, _ = make(
        FakeApi(["r"], objects=[source]), create_observables=True
    )
    connector._fetch_and_process_data()
    objects = sent_objects(helper)
    assert source["id"] in objects
    assert {item["type"] for item in objects.values()} == {"report", "indicator"}


@pytest.mark.parametrize("flag", [True, False])
def test_detection_flag(make, flag):
    source = indicator(1, "Domain-Name", "[domain-name:value = 'a.test']")
    connector, helper, _ = make(
        FakeApi(["r"], objects=[source]), set_detection_flag=flag
    )
    connector._fetch_and_process_data()
    sent = sent_objects(helper)[source["id"]]
    assert sent.get("x_opencti_detection", False) is flag


def test_related_to_relationships_can_be_removed(make):
    first, second = attack_pattern(1), attack_pattern(2)
    related = relationship(1, "related-to", first, second)
    uses = relationship(2, "uses", first, second)
    api = FakeApi(["r"], objects=[first, second, related, uses])
    connector, helper, _ = make(api, create_related_to=False)
    connector._fetch_and_process_data()
    objects = sent_objects(helper)
    assert related["id"] not in objects
    assert uses["id"] in objects
    (report,) = [item for item in objects.values() if item["type"] == "report"]
    assert related["id"] not in report["object_refs"]
    assert uses["id"] in report["object_refs"]


def test_custom_ttps_can_be_removed(make):
    custom = attack_pattern(1)
    known = attack_pattern(2, x_mitre_id="T1566")
    source = indicator(1, "Domain-Name", "[domain-name:value = 'a.test']")
    to_custom = relationship(1, "indicates", source, custom)
    to_known = relationship(2, "indicates", source, known)
    api = FakeApi(["r"], objects=[custom, known, source, to_custom, to_known])
    connector, helper, _ = make(api, create_custom_ttps=False)
    connector._fetch_and_process_data()
    objects = sent_objects(helper)
    assert custom["id"] not in objects
    assert to_custom["id"] not in objects
    assert {known["id"], source["id"], to_known["id"]} <= set(objects)
    (report,) = [item for item in objects.values() if item["type"] == "report"]
    assert custom["id"] not in report["object_refs"]


def test_empty_file_is_not_attached(make):
    connector, helper, _ = make(FakeApi(["r"], empty_files=True))
    connector._fetch_and_process_data()
    assert "x_opencti_files" not in sent_reports(helper)[0]


def test_invalid_label_is_skipped(make):
    connector, helper, _ = make(
        FakeApi(["r"]), report_labels_disabled="Not Valid,,drop-me"
    )
    connector._fetch_and_process_data()
    assert sent_reports(helper)[0]["labels"] == ["keep_me"]
    helper.connector_logger.warning.assert_called_once()


@pytest.mark.parametrize(
    "error, status, expected",
    [
        (requests.exceptions.HTTPError(), 401, ProviderApiAuthenticationError),
        (requests.exceptions.HTTPError(), 403, ProviderApiAuthorizationError),
        (requests.exceptions.HTTPError(), 429, ProviderApiRateLimitError),
        (requests.exceptions.HTTPError(), 503, ProviderApiServerError),
        (requests.exceptions.HTTPError(), 400, ProviderApiUnknownError),
        (requests.exceptions.ReadTimeout(), None, ProviderApiTimeoutError),
        (requests.exceptions.ConnectionError(), None, ProviderApiConnectionError),
    ],
)
def test_api_error_tells_the_reason(error, status, expected):
    assert ReportHub._api_error(error, status) is expected


def test_run_schedules_the_import(make):
    connector, helper, _ = make(FakeApi([]))
    connector.run()
    helper.schedule_process.assert_called_once_with(
        message_callback=connector._fetch_and_process_data, duration_period=300
    )
