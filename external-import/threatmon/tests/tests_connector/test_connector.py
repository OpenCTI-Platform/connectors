"""The connector loop: one failing data processor must not stop the others."""

from conftest import make_settings, run_once
from connector import ConnectorState, ThreatMonConnector
from connector.settings import ConnectorSettings
from connectors_sdk import BaseDataProcessor


class RecordingProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    work_name = "test"

    def __init__(self, name, fail=False):
        super().__init__()
        self.name = name
        self.fail = fail

    def collect(self):
        self.state.taxii_collections = {
            **(self.state.taxii_collections or {}),
            self.name: {"seen": True},
        }
        if self.fail:
            raise RuntimeError("API down")
        return []

    def transform(self, data):
        return []


def run(fake_helper, processors):
    settings = make_settings()
    state = ConnectorState()
    connector = ThreatMonConnector(
        settings=settings, state=state, data_processors=processors
    )
    state.inject_dependencies(fake_helper)
    for processor in processors:
        processor.inject_dependencies(
            settings=settings, helper=fake_helper, state=state
        )
    return run_once(connector)


def test_failing_processor_does_not_stop_the_next_one_and_progress_is_saved(
    fake_helper,
):
    errors = run(
        fake_helper,
        [RecordingProcessor("first", fail=True), RecordingProcessor("second")],
    )
    # Reported to OpenCTI (raised at the end of the run), after both ran.
    assert [str(e) for e in errors] == ["API down"]
    stored = fake_helper.stored_state
    assert set(stored["taxii_collections"]) == {"first", "second"}
    assert not stored.get("last_run")


def test_every_failure_is_reported(fake_helper):
    errors = run(
        fake_helper,
        [RecordingProcessor("a", fail=True), RecordingProcessor("b", fail=True)],
    )
    assert len(errors) == 2


def test_successful_run_sets_last_run(fake_helper):
    assert run(fake_helper, [RecordingProcessor("only")]) == []
    assert fake_helper.stored_state["last_run"]


def test_state_reset_from_the_ui_is_honoured(fake_helper):
    fake_helper.stored_state = {"taxii_collections": {"old": {}}}
    run(fake_helper, [RecordingProcessor("new")])
    assert set(fake_helper.stored_state["taxii_collections"]) == {"old", "new"}
    fake_helper.stored_state = None  # "Reset the connector state" in OpenCTI
    run(fake_helper, [RecordingProcessor("after-reset")])
    assert set(fake_helper.stored_state["taxii_collections"]) == {"after-reset"}
