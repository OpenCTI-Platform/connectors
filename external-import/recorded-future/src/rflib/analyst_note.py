import threading
from datetime import datetime, timedelta, timezone

import requests

from .rf_client import is_permanent_error
from .rf_to_stix2 import StixNote


class AnalystNote(threading.Thread):
    def __init__(
        self,
        helper,
        rfapi,
        rf_initial_lookback,
        rf_pull_signatures,
        rf_insikt_only,
        rf_topics,
        tlp,
        rf_person_to_TA,
        ta_to_intrusion_set,
        risk_as_score,
        risk_threshold,
        analyst_notes_guess_relationships,
        analyst_notes_include_context_entities=False,
    ):
        threading.Thread.__init__(self)
        self.helper = helper
        self.rfapi = rfapi
        self.rf_initial_lookback = rf_initial_lookback
        self.rf_pull_signatures = rf_pull_signatures
        self.rf_insikt_only = rf_insikt_only
        self.rf_topics = rf_topics
        self.tlp = tlp
        self.rf_person_to_TA = rf_person_to_TA
        self.ta_to_intrusion_set = ta_to_intrusion_set
        self.risk_as_score = risk_as_score
        self.risk_threshold = risk_threshold
        self.analyst_notes_guess_relationships = analyst_notes_guess_relationships
        self.analyst_notes_include_context_entities = (
            analyst_notes_include_context_entities
        )

    def _get_published_since(self, current_state):
        """Return the date from which notes are fetched, from the checkpoint or the lookback."""
        checkpoint = current_state.get("last_analyst_notes_published")
        if checkpoint:
            return datetime.fromisoformat(checkpoint)
        # Deployments upgraded from the fixed-window version only have the last run date
        last_run = current_state.get("last_analyst_notes_run")
        if last_run:
            return datetime.strptime(last_run, "%Y-%m-%d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
        return datetime.now(tz=timezone.utc) - timedelta(hours=self.rf_initial_lookback)

    def run(self):
        """
        Fetch and ingest RecordedFuture Analyst Notes
        :return:
        """
        now = datetime.now(tz=timezone.utc)
        current_state = self.helper.get_state() or {}
        published_since = self._get_published_since(current_state)
        self.helper.connector_logger.info(
            "[ANALYST NOTES] Fetching notes published since checkpoint",
            {"published_since": published_since.isoformat()},
        )

        # Friendly name will be displayed on OpenCTI platform
        friendly_name = "Recorded Future Analyst Notes"

        # Initiate a new work
        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, friendly_name
        )

        try:
            # Import, convert and send to OpenCTI platform Analyst Notes
            tas = self.rfapi.get_threat_actors()
            last_published = self.convert_and_send(published_since, tas, work_id)
        except Exception as e:
            self.helper.connector_logger.exception(
                "[ANALYST NOTES] Import failed, checkpoint not advanced",
                {"error": str(e)},
            )
            self.helper.api.work.to_processed(
                work_id, "Analyst Notes import failed", in_error=True
            )
            # Keep the first lower bound, so a retry does not lose the start of the range
            if not current_state.get("last_analyst_notes_published"):
                current_state = self.helper.get_state() or {}
                current_state["last_analyst_notes_published"] = (
                    published_since.isoformat()
                )
                self.helper.set_state(state=current_state)
            return

        current_state = self.helper.get_state() or {}
        current_state["last_analyst_notes_run"] = now.strftime("%Y-%m-%d %H:%M:%S")
        if last_published:
            current_state["last_analyst_notes_published"] = last_published.isoformat()
        self.helper.set_state(state=current_state)
        message = (
            f"{self.helper.connect_name} connector successfully run, Analyst Notes checkpoint: "
            + current_state.get(
                "last_analyst_notes_published", current_state["last_analyst_notes_run"]
            )
        )
        self.helper.api.work.to_processed(work_id, message)

    def convert_and_send(self, published_since, tas, work_id):
        """
        Pulls Analyst Notes, converts to Stix2, sends to OpenCTI
        :param published_since:
        :param tas:
        :param work_id:
        :return: the most recent published date among the notes sent, or None
        """
        self.helper.connector_logger.info(
            f"[ANALYST NOTES] Pull Signatures is {str(self.rf_pull_signatures)} of type "
            f"{type(self.rf_pull_signatures)}"
        )
        self.helper.connector_logger.info(
            f"[ANALYST NOTES] Insikt Only is {str(self.rf_insikt_only)} of type {type(self.rf_insikt_only)}"
        )
        self.helper.connector_logger.info(
            f"[ANALYST NOTES] Topics are {str(self.rf_topics)} of type {type(self.rf_topics)}"
        )
        notes = []
        notes_ids = []
        for topic in self.rf_topics:
            new_notes = self.rfapi.get_analyst_notes(
                published_since, self.rf_pull_signatures, self.rf_insikt_only, topic
            )
            for new_note in new_notes:
                if new_note["id"] not in notes_ids:
                    notes.append(new_note)
                    notes_ids.append(new_note["id"])

        self.helper.connector_logger.info(
            f"[ANALYST NOTES] Fetched {len(notes)} Analyst notes from API"
        )
        last_published = None
        for note in notes:
            try:
                stix_note = StixNote(
                    self.helper,
                    tas,
                    self.rfapi,
                    self.rf_person_to_TA,
                    self.ta_to_intrusion_set,
                    self.risk_as_score,
                    self.risk_threshold,
                    self.analyst_notes_guess_relationships,
                    self.analyst_notes_include_context_entities,
                )
                stix_note.from_json(note, self.tlp)
                if note.get("events"):
                    stix_note.create_event_relations(events=note["events"])
                elif self.analyst_notes_guess_relationships:
                    stix_note.create_relations()
                bundle = stix_note.to_stix_bundle()
            except Exception as exception:
                # A temporary API error (risk score, aliases) fails the run to retry the note
                if isinstance(
                    exception, requests.exceptions.RequestException
                ) and not is_permanent_error(exception):
                    raise
                self.helper.connector_logger.warning(
                    "[ANALYST NOTES] Bundle has been skipped due to exception",
                    {
                        "note_id": note.get("id"),
                        "note_title": note.get("attributes", {}).get("title"),
                        "error": str(exception),
                    },
                )
                continue
            self.helper.connector_logger.info(
                "[ANALYST NOTES] Sending Bundle to server with "
                + str(len(bundle.objects))
                + " objects"
            )
            # A send failure fails the run, so the checkpoint does not move past this note
            self.helper.send_stix2_bundle(bundle.serialize(), work_id=work_id)
            published = datetime.fromisoformat(note["attributes"]["published"])
            if last_published is None or published > last_published:
                last_published = published
        return last_published
