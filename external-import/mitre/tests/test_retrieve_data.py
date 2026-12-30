import io
import json
import urllib.error
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from src.__main__ import Mitre
from src.models.configs.mitre_configs import _ConfigLoaderMitre

URL = "https://example.test/enterprise.json"


@pytest.fixture
def helper():
    return MagicMock()


@pytest.fixture
def connector(helper):
    config = SimpleNamespace(
        mitre=_ConfigLoaderMitre(), model_dump_pycti=lambda: {}  # helper is mocked
    )
    with patch("src.__main__.ConfigLoader", return_value=config), patch(
        "src.__main__.OpenCTIConnectorHelper", return_value=helper
    ):
        return Mitre()


def test_retrieve_data_returns_the_bundle(connector):
    bundle = {"objects": [{"type": "malware", "id": "malware--1"}]}
    response = io.BytesIO(json.dumps(bundle).encode())

    with patch("src.__main__.urllib.request.urlopen", return_value=response):
        data = connector.retrieve_data(URL)

    assert [obj["id"] for obj in data["objects"]] == ["malware--1"]


def test_retrieve_data_links_data_components_to_the_techniques_they_detect(connector):
    bundle = {
        "objects": [
            {"type": "attack-pattern", "id": "attack-pattern--1"},
            {
                "type": "relationship",
                "id": "relationship--1",
                "relationship_type": "detects",
                "source_ref": "x-mitre-detection-strategy--1",
                "target_ref": "attack-pattern--1",
            },
            {
                "type": "x-mitre-detection-strategy",
                "id": "x-mitre-detection-strategy--1",
                "x_mitre_analytic_refs": ["x-mitre-analytic--1"],
            },
            {
                "type": "x-mitre-analytic",
                "id": "x-mitre-analytic--1",
                "x_mitre_log_source_references": [
                    {"x_mitre_data_component_ref": "x-mitre-data-component--1"}
                ],
            },
            {
                "type": "x-mitre-data-component",
                "id": "x-mitre-data-component--1",
                "name": "Process Creation",
            },
        ]
    }
    response = io.BytesIO(json.dumps(bundle).encode())

    with patch("src.__main__.urllib.request.urlopen", return_value=response):
        data = connector.retrieve_data(URL)

    assert any(
        obj.get("type") == "relationship"
        and obj.get("relationship_type") == "detects"
        and obj.get("source_ref") == "x-mitre-data-component--1"
        and obj.get("target_ref") == "attack-pattern--1"
        for obj in data["objects"]
    )


def test_retrieve_data_creates_one_link_when_two_analytics_share_a_data_component(
    connector,
):
    bundle = {
        "objects": [
            {"type": "attack-pattern", "id": "attack-pattern--1"},
            {
                "type": "relationship",
                "id": "relationship--1",
                "relationship_type": "detects",
                "source_ref": "x-mitre-detection-strategy--1",
                "target_ref": "attack-pattern--1",
            },
            {
                "type": "x-mitre-detection-strategy",
                "id": "x-mitre-detection-strategy--1",
                "x_mitre_analytic_refs": [
                    "x-mitre-analytic--1",
                    "x-mitre-analytic--2",
                ],
            },
            {
                "type": "x-mitre-analytic",
                "id": "x-mitre-analytic--1",
                "x_mitre_log_source_references": [
                    {"x_mitre_data_component_ref": "x-mitre-data-component--1"}
                ],
            },
            {
                "type": "x-mitre-analytic",
                "id": "x-mitre-analytic--2",
                "x_mitre_log_source_references": [
                    {"x_mitre_data_component_ref": "x-mitre-data-component--1"}
                ],
            },
            {
                "type": "x-mitre-data-component",
                "id": "x-mitre-data-component--1",
                "name": "Process Creation",
            },
        ]
    }
    response = io.BytesIO(json.dumps(bundle).encode())

    with patch("src.__main__.urllib.request.urlopen", return_value=response):
        data = connector.retrieve_data(URL)

    links = sum(
        1
        for obj in data["objects"]
        if obj.get("type") == "relationship"
        and obj.get("relationship_type") == "detects"
        and obj.get("source_ref") == "x-mitre-data-component--1"
        and obj.get("target_ref") == "attack-pattern--1"
    )
    assert links == 1


def test_retrieve_data_gives_the_new_link_the_author_and_markings_of_the_strategy_link(
    connector,
):
    bundle = {
        "objects": [
            {"type": "attack-pattern", "id": "attack-pattern--1"},
            {
                "type": "relationship",
                "id": "relationship--1",
                "relationship_type": "detects",
                "source_ref": "x-mitre-detection-strategy--1",
                "target_ref": "attack-pattern--1",
                "created_by_ref": "identity--mitre",
                "object_marking_refs": ["marking-definition--test"],
            },
            {
                "type": "x-mitre-detection-strategy",
                "id": "x-mitre-detection-strategy--1",
                "x_mitre_analytic_refs": ["x-mitre-analytic--1"],
            },
            {
                "type": "x-mitre-analytic",
                "id": "x-mitre-analytic--1",
                "x_mitre_log_source_references": [
                    {"x_mitre_data_component_ref": "x-mitre-data-component--1"}
                ],
            },
            {"type": "x-mitre-data-component", "id": "x-mitre-data-component--1"},
        ]
    }
    response = io.BytesIO(json.dumps(bundle).encode())

    with patch("src.__main__.urllib.request.urlopen", return_value=response):
        data = connector.retrieve_data(URL)

    link = next(
        obj
        for obj in data["objects"]
        if obj.get("type") == "relationship"
        and obj.get("source_ref") == "x-mitre-data-component--1"
        and obj.get("target_ref") == "attack-pattern--1"
    )
    assert link.get("created_by_ref") == "identity--mitre"
    assert link.get("object_marking_refs") == ["marking-definition--test"]


@pytest.mark.parametrize(
    "missing_id",
    [
        pytest.param("x-mitre-detection-strategy--1", id="missing_strategy"),
        pytest.param("x-mitre-analytic--1", id="missing_analytic"),
        pytest.param("x-mitre-data-component--1", id="missing_data_component"),
        pytest.param("attack-pattern--1", id="missing_technique"),
    ],
)
def test_retrieve_data_creates_no_link_when_the_chain_is_broken(connector, missing_id):
    objects = [
        {"type": "attack-pattern", "id": "attack-pattern--1"},
        {
            "type": "relationship",
            "id": "relationship--1",
            "relationship_type": "detects",
            "source_ref": "x-mitre-detection-strategy--1",
            "target_ref": "attack-pattern--1",
        },
        {
            "type": "x-mitre-detection-strategy",
            "id": "x-mitre-detection-strategy--1",
            "x_mitre_analytic_refs": ["x-mitre-analytic--1"],
        },
        {
            "type": "x-mitre-analytic",
            "id": "x-mitre-analytic--1",
            "x_mitre_log_source_references": [
                {"x_mitre_data_component_ref": "x-mitre-data-component--1"}
            ],
        },
        {"type": "x-mitre-data-component", "id": "x-mitre-data-component--1"},
    ]
    bundle = {"objects": [obj for obj in objects if obj["id"] != missing_id]}
    response = io.BytesIO(json.dumps(bundle).encode())

    with patch("src.__main__.urllib.request.urlopen", return_value=response):
        data = connector.retrieve_data(URL)

    assert not any(
        obj.get("type") == "relationship"
        and obj.get("source_ref", "").startswith("x-mitre-data-component--")
        for obj in data["objects"]
    )


@pytest.mark.parametrize(
    "error",
    [
        pytest.param(urllib.error.URLError("unreachable"), id="url_error"),
        pytest.param(
            urllib.error.HTTPError(URL, 503, "unavailable", {}, None), id="http_error"
        ),
        pytest.param(
            urllib.error.ContentTooShortError("too short", b""), id="content_too_short"
        ),
    ],
)
def test_retrieve_data_re_raises_a_download_error(connector, helper, error):
    with patch("src.__main__.urllib.request.urlopen", side_effect=error):
        with pytest.raises(type(error)) as raised:
            connector.retrieve_data(URL)

    assert raised.value is error
    helper.log_error.assert_called_once()
    helper.metric.inc.assert_called_once_with("client_error_count")


def test_run_gives_the_callback_to_the_scheduler_of_pycti(connector, helper):
    connector.run()

    helper.schedule_process.assert_called_once_with(
        message_callback=connector.process, duration_period=60
    )


def test_process_re_raises_the_error_of_a_run(connector, helper):
    error = RuntimeError("boom")
    connector.process_data = MagicMock(side_effect=error)

    with pytest.raises(RuntimeError) as raised:
        connector.process()

    assert raised.value is error
    helper.log_error.assert_called_once_with("boom")
    helper.metric.state.assert_called_with("idle")


@pytest.mark.parametrize("stop", [KeyboardInterrupt, SystemExit])
def test_process_stops_the_connector_cleanly(connector, helper, stop):
    connector.process_data = MagicMock(side_effect=stop)

    with pytest.raises(SystemExit) as raised:
        connector.process()

    assert raised.value.code == 0
    helper.metric.state.assert_any_call("stopped")


def test_process_does_not_run_before_the_interval_has_passed(connector, helper):
    with patch("src.__main__.get_unixtime_now", return_value=1_000_000):
        helper.get_state.return_value = {"last_run": 1_000_000 - 3600}

        connector.process()

    helper.api.work.initiate_work.assert_not_called()


def test_process_data_closes_the_work_in_error_and_re_raises(connector, helper):
    error = urllib.error.URLError("unreachable")
    helper.get_state.return_value = None
    helper.api.work.initiate_work.return_value = "work-id"

    with patch("src.__main__.urllib.request.urlopen", side_effect=error):
        with pytest.raises(urllib.error.URLError) as raised:
            connector.process_data()

    assert raised.value is error
    helper.api.work.to_processed.assert_called_once_with(
        "work-id", "Connector failed: <urlopen error unreachable>", in_error=True
    )
    # last_run is not stored: the next check runs again
    helper.set_state.assert_not_called()


def test_process_data_closes_the_work_in_error_when_sending_fails(connector, helper):
    helper.get_state.return_value = None
    helper.api.work.initiate_work.return_value = "work-id"
    helper.send_stix2_bundle.side_effect = RuntimeError("queue down")
    bundle = {"objects": [{"type": "malware", "id": "malware--1"}]}

    with patch(
        "src.__main__.urllib.request.urlopen",
        return_value=io.BytesIO(json.dumps(bundle).encode()),
    ):
        with pytest.raises(RuntimeError, match="queue down"):
            connector.process_data()

    helper.api.work.to_processed.assert_called_once_with(
        "work-id", "Connector failed: queue down", in_error=True
    )
    helper.set_state.assert_not_called()


def test_process_data_closes_the_work_as_processed_on_success(connector, helper):
    helper.get_state.return_value = None
    helper.api.work.initiate_work.return_value = "work-id"
    bundle = {"objects": [{"type": "malware", "id": "malware--1"}]}

    with patch(
        "src.__main__.urllib.request.urlopen",
        side_effect=lambda *args, **kwargs: io.BytesIO(json.dumps(bundle).encode()),
    ):
        connector.process_data()

    helper.api.work.to_processed.assert_called_once()
    assert "in_error" not in helper.api.work.to_processed.call_args.kwargs
    helper.set_state.assert_called_once()
