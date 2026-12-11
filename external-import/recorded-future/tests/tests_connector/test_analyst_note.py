from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import requests
from rflib.analyst_note import AnalystNote
from rflib.rf_client import ANALYST_NOTES_SEARCH_ENDPOINT, RFClient


def _build_analyst_note(state, notes=None):
    helper = MagicMock()
    helper.get_state.return_value = state
    rfapi = MagicMock()
    rfapi.get_analyst_notes.return_value = notes or []
    analyst_note = AnalystNote(
        helper=helper,
        rfapi=rfapi,
        rf_initial_lookback=48,
        rf_pull_signatures=False,
        rf_insikt_only=True,
        rf_topics=["topic-a"],
        tlp="amber+strict",
        rf_person_to_TA=False,
        ta_to_intrusion_set=False,
        risk_as_score=False,
        risk_threshold=60,
        analyst_notes_guess_relationships=False,
    )
    return analyst_note, helper, rfapi


def _note(note_id, published):
    return {"id": note_id, "attributes": {"title": note_id, "published": published}}


def _published_since(rfapi):
    return rfapi.get_analyst_notes.call_args.args[0]


# Scenario: the next run starts from the stored published-date checkpoint (issue #8769)
def test_run_fetches_notes_published_since_checkpoint():
    analyst_note, _, rfapi = _build_analyst_note(
        {"last_analyst_notes_published": "2026-12-01T10:00:00.500000+00:00"}
    )

    analyst_note.run()

    assert _published_since(rfapi) == datetime(
        2026, 12, 1, 10, 0, 0, 500000, tzinfo=timezone.utc
    )


# Scenario: an upgraded deployment starts from its last run, not from the lookback
def test_run_without_checkpoint_starts_from_last_run():
    analyst_note, _, rfapi = _build_analyst_note(
        {"last_analyst_notes_run": "2026-12-01 10:00:00"}
    )

    analyst_note.run()

    assert _published_since(rfapi) == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)


# Scenario: an empty state starts from the initial lookback
def test_run_with_empty_state_uses_initial_lookback():
    analyst_note, _, rfapi = _build_analyst_note({})

    analyst_note.run()

    expected = datetime.now(tz=timezone.utc) - timedelta(hours=48)
    assert abs(_published_since(rfapi) - expected) < timedelta(minutes=1)


# Scenario: the checkpoint is the most recent published date among the notes sent,
# whatever the order of the API response, and a note that fails to convert is skipped
@patch("rflib.analyst_note.StixNote")
def test_run_stores_most_recent_published_date_of_sent_notes(mock_stix_note):
    notes = [
        _note("older", "2026-12-02T08:00:00.000Z"),
        _note("newest-failing", "2026-12-04T08:00:00.000Z"),
        _note("newest-sent", "2026-12-03T08:00:00.000Z"),
    ]
    analyst_note, helper, _ = _build_analyst_note(
        {"last_analyst_notes_published": "2026-12-01T00:00:00+00:00"}, notes
    )
    mock_stix_note.return_value.to_stix_bundle.side_effect = [
        MagicMock(),
        Exception("boom"),
        MagicMock(),
    ]

    analyst_note.run()

    assert helper.send_stix2_bundle.call_count == 2
    helper.connector_logger.warning.assert_called_once()
    saved_state = helper.set_state.call_args.kwargs["state"]
    assert saved_state["last_analyst_notes_published"] == "2026-12-03T08:00:00+00:00"
    helper.api.work.to_processed.assert_called_once()
    assert "in_error" not in helper.api.work.to_processed.call_args.kwargs


# Scenario: a send failure fails the run, so a note sent later cannot move the
# checkpoint past it
@patch("rflib.analyst_note.StixNote")
def test_run_send_failure_keeps_checkpoint(mock_stix_note):
    notes = [
        _note("older-failing", "2026-12-02T08:00:00.000Z"),
        _note("newer", "2026-12-03T08:00:00.000Z"),
    ]
    analyst_note, helper, _ = _build_analyst_note(
        {"last_analyst_notes_published": "2026-12-01T00:00:00+00:00"}, notes
    )
    helper.send_stix2_bundle.side_effect = Exception("queue down")

    analyst_note.run()

    helper.set_state.assert_not_called()
    assert helper.api.work.to_processed.call_args.kwargs == {"in_error": True}


# Scenario: a failed run does not advance the checkpoint and marks the work in error
def test_run_failure_keeps_checkpoint():
    analyst_note, helper, rfapi = _build_analyst_note(
        {"last_analyst_notes_published": "2026-12-01T00:00:00+00:00"}
    )
    rfapi.get_analyst_notes.side_effect = Exception("API down")

    analyst_note.run()

    helper.set_state.assert_not_called()
    assert helper.api.work.to_processed.call_args.kwargs == {"in_error": True}


# Scenario: the search asks for notes published since an absolute date
def test_get_analyst_notes_sends_published_since_range():
    client = RFClient(token="test-token", helper=MagicMock())
    client.session = MagicMock()
    client.session.post.return_value.json.return_value = {
        "counts": {"returned": 0, "total": 0}
    }

    client.get_analyst_notes(
        datetime(2026, 12, 1, 10, 0, 0, 500000, tzinfo=timezone.utc),
        insikt_only=False,
    )

    client.session.post.assert_called_once_with(
        ANALYST_NOTES_SEARCH_ENDPOINT,
        json={"published": "[2026-12-01T10:00:00.500000Z,)"},
    )


def _search_response(note):
    response = MagicMock()
    response.json.return_value = {
        "counts": {"returned": 1, "total": 1},
        "data": [note],
    }
    return response


def _http_error_response(status):
    response = MagicMock()
    response.status_code = status
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        f"{status} error", response=response
    )
    return response


# Scenario: a lookup error that will fail again (4xx) keeps the note, without events
def test_get_analyst_notes_keeps_note_on_permanent_lookup_error():
    client = RFClient(token="test-token", helper=MagicMock())
    client.session = MagicMock()
    client.session.post.side_effect = [
        _search_response(_note("note-1", "2026-12-02T08:00:00.000Z")),
        _http_error_response(404),
    ]

    notes = client.get_analyst_notes(datetime(2026, 12, 1, tzinfo=timezone.utc))

    assert [note["id"] for note in notes] == ["note-1"]
    assert "events" not in notes[0]
    client.helper.connector_logger.warning.assert_called_once()


# Scenario: a temporary lookup error (5xx, rate limit) fails the run to retry it
@pytest.mark.parametrize("status", [500, 429])
def test_get_analyst_notes_raises_on_temporary_lookup_error(status):
    client = RFClient(token="test-token", helper=MagicMock())
    client.session = MagicMock()
    client.session.post.side_effect = [
        _search_response(_note("note-1", "2026-12-02T08:00:00.000Z")),
        _http_error_response(status),
    ]

    with pytest.raises(requests.exceptions.HTTPError):
        client.get_analyst_notes(datetime(2026, 12, 1, tzinfo=timezone.utc))


# Scenario: a detection rule that will fail again (4xx) keeps the note, without the rule
def test_get_analyst_notes_keeps_note_on_permanent_detection_rule_error():
    client = RFClient(token="test-token", helper=MagicMock())
    client.session = MagicMock()
    note = _note("note-1", "2026-12-02T08:00:00.000Z")
    note["attributes"]["attachment"] = "rule.yar"
    client.session.post.side_effect = [
        _search_response(note),
        MagicMock(),
    ]
    client.get_attachment = MagicMock(
        side_effect=_http_error_response(404).raise_for_status.side_effect
    )

    notes = client.get_analyst_notes(
        datetime(2026, 12, 1, tzinfo=timezone.utc), pull_signatures=True
    )

    assert [note["id"] for note in notes] == ["note-1"]
    assert notes[0]["attributes"]["attachments"] == []


# Scenario: a failed first run keeps its lower bound, so the retry does not
# recompute the lookback from a later time
def test_first_run_failure_persists_lower_bound():
    analyst_note, helper, rfapi = _build_analyst_note({})
    rfapi.get_analyst_notes.side_effect = Exception("API down")

    analyst_note.run()

    saved_state = helper.set_state.call_args.kwargs["state"]
    assert saved_state["last_analyst_notes_published"] == (
        _published_since(rfapi).isoformat()
    )


# Scenario: a temporary API error during the conversion (risk score) fails the run
# instead of skipping an older note while a newer one moves the checkpoint
@patch("rflib.analyst_note.StixNote")
def test_run_temporary_error_during_conversion_keeps_checkpoint(mock_stix_note):
    notes = [
        _note("older-risk-failing", "2026-12-02T08:00:00.000Z"),
        _note("newer", "2026-12-03T08:00:00.000Z"),
    ]
    analyst_note, helper, _ = _build_analyst_note(
        {"last_analyst_notes_published": "2026-12-01T00:00:00+00:00"}, notes
    )
    mock_stix_note.return_value.from_json.side_effect = [
        _http_error_response(500).raise_for_status.side_effect,
        None,
    ]

    analyst_note.run()

    helper.set_state.assert_not_called()
    helper.send_stix2_bundle.assert_not_called()


# Scenario: a permanent API error during the conversion skips the note
@patch("rflib.analyst_note.StixNote")
def test_run_permanent_error_during_conversion_skips_note(mock_stix_note):
    notes = [
        _note("older-risk-failing", "2026-12-02T08:00:00.000Z"),
        _note("newer", "2026-12-03T08:00:00.000Z"),
    ]
    analyst_note, helper, _ = _build_analyst_note(
        {"last_analyst_notes_published": "2026-12-01T00:00:00+00:00"}, notes
    )
    mock_stix_note.return_value.from_json.side_effect = [
        _http_error_response(400).raise_for_status.side_effect,
        None,
    ]

    analyst_note.run()

    helper.send_stix2_bundle.assert_called_once()
    saved_state = helper.set_state.call_args.kwargs["state"]
    assert saved_state["last_analyst_notes_published"] == "2026-12-03T08:00:00+00:00"


def _pdf_note():
    note = _note("note-1", "2026-12-02T08:00:00.000Z")
    note["attributes"]["attachment"] = "report.pdf"
    return note


# Scenario: a PDF that will fail again (4xx) keeps the note, without the PDF
def test_get_analyst_notes_keeps_note_on_permanent_pdf_error():
    client = RFClient(token="test-token", helper=MagicMock())
    client.session = MagicMock()
    client.session.post.side_effect = [_search_response(_pdf_note()), MagicMock()]
    client.get_analyst_note_attachment = MagicMock(
        side_effect=_http_error_response(404).raise_for_status.side_effect
    )

    notes = client.get_analyst_notes(datetime(2026, 12, 1, tzinfo=timezone.utc))

    assert notes[0]["attributes"]["attachments"] == []


# Scenario: a temporary PDF error (5xx) fails the run to retry it
def test_get_analyst_notes_raises_on_temporary_pdf_error():
    client = RFClient(token="test-token", helper=MagicMock())
    client.session = MagicMock()
    client.session.post.side_effect = [_search_response(_pdf_note())]
    client.get_analyst_note_attachment = MagicMock(
        side_effect=_http_error_response(500).raise_for_status.side_effect
    )

    with pytest.raises(requests.exceptions.HTTPError):
        client.get_analyst_notes(datetime(2026, 12, 1, tzinfo=timezone.utc))
