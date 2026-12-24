import datetime
import re
import threading

import pycti
import pytz
import requests
import stix2
from pycti import StixCoreRelationship

from .constants import (
    OPT_IN_PLAYBOOK_ALERT_CATEGORIES,
    PLAYBOOK_ALERT_PRIORITIES,
    SUPPORTED_PLAYBOOK_ALERT_CATEGORIES,
    TLP_MAP,
)
from .rf_client import is_permanent_error
from .utils import make_markdown_table

# Recorded Future marks entities in free text as <e id=ip:1.2.3.4>1.2.3.4</e>
ENTITY_TAG = re.compile(r"<e\b[^>]*>(.*?)</e>", re.S)


class OpenCTILookupError(Exception):
    """The OpenCTI lookup of an existing Incident failed (temporary)."""


class RecordedFuturePlaybookAlertConnector(threading.Thread):
    def __init__(
        self,
        helper,
        rf_alerts_api,
        categories,
        severity_threshold_domain_abuse,
        severity_threshold_identity_novel_exposures,
        severity_threshold_code_repo_leakage,
        severity_threshold_cyber_vulnerability,
        severity_threshold_third_party_risk,
        debug,
        tlp,
    ):
        threading.Thread.__init__(self)
        self.helper = helper

        self.helper.connector_logger.info(
            "Starting Recorded Future Playbook Alert connector module initialization"
        )

        # Additional configuration
        self.work_id = None
        self.author = self._create_author()
        self.tlp = self.tlp = TLP_MAP.get(tlp, None)
        self.playbook_categories = []
        self.threshold_domain_abuse = severity_threshold_domain_abuse
        self.threshold_identity_novel_exposure = (
            severity_threshold_identity_novel_exposures
        )
        self.threshold_code_repo_leakage = severity_threshold_code_repo_leakage
        self.threshold_cyber_vulnerability = severity_threshold_cyber_vulnerability
        self.threshold_third_party_risk = severity_threshold_third_party_risk
        self.debug_var = debug

        self.playbook_alert_priority_threshold = {
            "identity_novel_exposures": self.threshold_identity_novel_exposure,
            "domain_abuse": self.threshold_domain_abuse,
            "code_repo_leakage": self.threshold_code_repo_leakage,
            "cyber_vulnerability": self.threshold_cyber_vulnerability,
            "third_party_risk": self.threshold_third_party_risk,
        }

        self.api_recorded_future = rf_alerts_api

        self.severity_links = {
            "High": "high",
            "Moderate": "medium",
            "Informational": "low",
        }

        # option categories is empty means all supported categories, except the
        # opt-in ones that need an extra Recorded Future module
        if not categories:
            self.playbook_categories = [
                category
                for category in SUPPORTED_PLAYBOOK_ALERT_CATEGORIES
                if category not in OPT_IN_PLAYBOOK_ALERT_CATEGORIES
            ]
        else:
            for category in categories:
                if category in SUPPORTED_PLAYBOOK_ALERT_CATEGORIES:
                    self.playbook_categories.append(category)
                else:
                    self.helper.connector_logger.error(
                        f"Invalid or unsupported playbook alert category: {category}"
                    )

    @staticmethod
    def _create_author():
        """Creates Recorded Future Author"""
        return stix2.Identity(
            id=pycti.Identity.generate_id("Recorded Future", "organization"),
            name="Recorded Future",
            identity_class="organization",
        )

    def run(self):
        timestamp = datetime.datetime.now(pytz.timezone("UTC"))
        self.work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id,
            "Recorded Future Playbook Alerts",
        )
        current_state = self.helper.get_state()
        failed_searches = 0
        failed_alerts = 0
        for playbook_type in self.playbook_categories:
            self.api_recorded_future.playbook_alerts_summaries = []
            state_key = f"last_playbook_alerts_run_{playbook_type}"
            if current_state is not None and state_key in current_state:
                trigger_from = current_state[state_key]
            else:
                # Persist the initial bound: a retry after a temporary failure must
                # search the same window instead of a later one
                initial_from = timestamp - datetime.timedelta(days=1)
                self.update_state(playbook_type, initial_from)
                trigger_from = initial_from.strftime("%Y-%m-%dT%H:%M:%S")
            try:
                self.api_recorded_future.get_playbook_id(
                    category=playbook_type,
                    trigger_from=trigger_from,
                    trigger_to=timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
                    priority_threshold=self.playbook_alert_priority_threshold[
                        playbook_type
                    ],
                )
            except Exception as err:
                # Keep the old checkpoint so the next run searches the same window
                self.helper.connector_logger.error(
                    "[PLAYBOOK ALERTS] Search failed, it will be retried",
                    meta={"category": playbook_type, "error": str(err)},
                )
                failed_searches += 1
                continue

            # A category with an alert failed on a temporary error keeps its
            # checkpoint, so the alert is retried
            category_failed = False
            for plb_alert in self.api_recorded_future.playbook_alerts_summaries:
                try:
                    self.helper.connector_logger.info(
                        plb_alert.title + " - " + plb_alert.playbook_alert_id
                    )
                    playbook_alert = (
                        self.api_recorded_future.get_complete_playbook_alert(plb_alert)
                    )
                    if playbook_alert is None:
                        raise ValueError("Playbook alert could not be retrieved")
                    if (
                        playbook_alert["data"]["panel_status"]["status"] != "Dismissed"
                        or plb_alert.category == "third_party_risk"
                    ):
                        if plb_alert.category == "identity_novel_exposures":
                            self.create_incident_from_playbook_alert_identity_novel_exposures(
                                playbook_alert
                            )
                        elif plb_alert.category == "domain_abuse":
                            self.create_incident_from_playbook_alert_domain_abuse(
                                playbook_alert
                            )
                        elif plb_alert.category == "code_repo_leakage":
                            self.create_incident_from_playbook_alert_code_repo_leakage(
                                playbook_alert
                            )
                        elif plb_alert.category == "cyber_vulnerability":
                            self.create_incident_from_playbook_alert_cyber_vulnerability(
                                playbook_alert
                            )
                        elif plb_alert.category == "third_party_risk":
                            self.create_incident_from_playbook_alert_third_party_risk(
                                playbook_alert
                            )
                    else:
                        self.debug(
                            str("Dismissed : ")
                            + playbook_alert["data"]["playbook_alert_id"]
                        )
                except Exception as err:
                    alert_meta = {
                        "alert_id": plb_alert.playbook_alert_id,
                        "category": plb_alert.category,
                    }
                    if isinstance(err, OpenCTILookupError) or (
                        isinstance(err, requests.exceptions.RequestException)
                        and not is_permanent_error(err)
                    ):
                        self.helper.connector_logger.error(
                            "[PLAYBOOK ALERTS] Alert failed, it will be retried",
                            meta=alert_meta,
                        )
                        failed_alerts += 1
                        category_failed = True
                    else:
                        # It would fail again: skip it, so it does not hold the checkpoint
                        self.helper.connector_logger.warning(
                            "[PLAYBOOK ALERTS] Alert skipped, it cannot be imported",
                            meta={**alert_meta, "error": repr(err)},
                        )

            if not category_failed:
                # Same instant as the search window end: alerts triggered during
                # the run are fetched by the next one
                self.update_state(playbook_type, timestamp)

        failures = []
        if failed_searches:
            failures.append(f"{failed_searches} playbook alert search(es)")
        if failed_alerts:
            failures.append(f"{failed_alerts} playbook alert(s)")
        if failures:
            self.helper.api.work.to_processed(
                self.work_id,
                f"{' and '.join(failures)} failed, see the connector logs",
                in_error=True,
            )
            return

        message = (
            f"{self.helper.connect_name} connector successfully run for Playbook Alerts"
        )
        self.helper.api.work.to_processed(self.work_id, message)

    def debug(self, text):
        if self.debug_var:
            self.helper.connector_logger.error(text)

    def _is_new_below_threshold(self, playbook_alert, incident_id, category):
        """An updated alert below the threshold only updates an existing Incident."""
        priority = playbook_alert["data"]["panel_status"]["priority"]
        threshold = self.playbook_alert_priority_threshold[category]
        if priority in PLAYBOOK_ALERT_PRIORITIES[threshold]:
            return False
        return not self._incident_exists(incident_id)

    def _incident_exists(self, incident_id):
        try:
            return self.helper.api.incident.read(id=incident_id) is not None
        except Exception as err:
            raise OpenCTILookupError(str(err)) from err

    def update_state(self, playbook_type, timestamp):
        current_state = self.helper.get_state() or {}
        current_state[f"last_playbook_alerts_run_{playbook_type}"] = timestamp.strftime(
            "%Y-%m-%dT%H:%M:%S"
        )
        self.helper.set_state(current_state)

    def create_incident_from_playbook_alert_cyber_vulnerability(self, playbook_alert):
        """
        :param playbook_alert:
        :return:
        """

        bundle_objects = []
        vulnerability_name = (
            playbook_alert.get("data").get("panel_status", {}).get("entity_name", "")
        )
        playbook_alert_summary = make_markdown_table(
            [
                ["Attribute", "Value"],
                [
                    "Alert category",
                    playbook_alert.get("data")
                    .get("panel_status", {})
                    .get("case_rule_label", ""),
                ],
                [
                    "Alert created",
                    playbook_alert.get("data")
                    .get("panel_status", {})
                    .get("created", ""),
                ],
                [
                    "Alert updated",
                    playbook_alert.get("data")
                    .get("panel_status", {})
                    .get("updated", ""),
                ],
                [
                    "Alert priority",
                    self.severity_links[
                        playbook_alert.get("data")
                        .get("panel_status", {})
                        .get("priority", "Moderate")
                    ],
                ],
                ["Alert ID", playbook_alert.get("data").get("playbook_alert_id", "")],
                [
                    "Alert Rule",
                    playbook_alert.get("data")
                    .get("panel_status", {})
                    .get("alert_rule", {})
                    .get("name", ""),
                ],
            ]
        )

        targets = []
        for target in (
            playbook_alert.get("data")
            .get("panel_evidence_summary", {})
            .get("summary", {})
            .get("targets", [])
        ):
            targets.append(target.get("name"))
        playbook_alert_evidence = make_markdown_table(
            [
                ["Attribute", "Value"],
                ["Vulnerability", vulnerability_name],
                [
                    "Vulnerability Lifecycle Stage",
                    playbook_alert.get("data")
                    .get("panel_status", {})
                    .get("lifecycle_stage", ""),
                ],
                [
                    "Vulnerability Risk Score",
                    str(
                        playbook_alert.get("data")
                        .get("panel_status", {})
                        .get("risk_score", "")
                    ),
                ],
                [
                    "Vulnerability Criticality",
                    playbook_alert.get("data")
                    .get("panel_status", {})
                    .get("entity_criticality", ""),
                ],
                ["Vulnerability Targets", ", ".join(targets)],
            ]
        )

        markdown_array = [["Name", "Description"]]
        for risk_rule in (
            playbook_alert.get("data")
            .get("panel_evidence_summary", {})
            .get("summary", {})
            .get("risk_rules", [])
        ):
            markdown_array.append([risk_rule.get("rule"), risk_rule.get("description")])
        playbook_risk_rule = make_markdown_table(markdown_array)

        playbook_alert_description = f"""
### Alert Metadata \n
{playbook_alert_summary} \n

### Evidences \n
{playbook_alert_evidence} \n

### Risk Rules \n
{playbook_risk_rule} \n
        """

        playbook_alert_name = str(
            "["
            + playbook_alert["data"]["panel_status"]["case_rule_label"]
            + "] "
            + playbook_alert["data"]["panel_status"]["entity_name"]
        )

        # added an external reference to point the alert in RF portal
        stix_external_ref = stix2.ExternalReference(
            source_name="Recorded Future",
            url="https://app.recordedfuture.com/portal/alerts/"
            + playbook_alert["data"]["playbook_alert_id"],
        )

        stix_incident = stix2.Incident(
            id=pycti.Incident.generate_id(
                playbook_alert_name, playbook_alert["data"]["panel_status"]["created"]
            ),
            name=playbook_alert_name,
            object_marking_refs=self.tlp,
            description=playbook_alert_description,
            first_seen=playbook_alert["data"]["panel_status"]["created"],
            last_seen=playbook_alert["data"]["panel_status"]["updated"],
            created=playbook_alert["data"]["panel_status"]["created"],
            modified=playbook_alert["data"]["panel_status"]["updated"],
            allow_custom=True,
            severity=self.severity_links[
                playbook_alert["data"]["panel_status"]["priority"]
            ],
            incident_type=playbook_alert["data"]["panel_status"]["case_rule_label"],
            labels=[str(playbook_alert["data"]["panel_status"]["case_rule_label"])],
            external_references=[stix_external_ref],
            created_by_ref=self.author["id"],
        )
        if self._is_new_below_threshold(
            playbook_alert, stix_incident["id"], "cyber_vulnerability"
        ):
            return
        bundle_objects.append(stix_incident)

        stix_vulnerability = stix2.Vulnerability(
            id=pycti.Vulnerability.generate_id(name=vulnerability_name),
            name=playbook_alert["data"]["panel_status"]["entity_name"],
            created_by_ref=self.author["id"],
            object_marking_refs=[stix2.TLP_WHITE],
        )
        bundle_objects.append(stix_vulnerability)

        relationship = stix2.Relationship(
            id=pycti.StixCoreRelationship.generate_id(
                relationship_type="targets",
                source_ref=stix_incident.id,
                target_ref=stix_vulnerability.id,
            ),
            source_ref=stix_incident.id,
            target_ref=stix_vulnerability.id,
            relationship_type="targets",
        )
        bundle_objects.append(relationship)

        bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True).serialize()
        self.helper.send_stix2_bundle(bundle, update=True, work_id=self.work_id)

    def create_incident_from_playbook_alert_code_repo_leakage(self, playbook_alert):
        bundle_objects = []
        playbook_alert_description = make_markdown_table(
            [
                ["Panel", "Status"],
                ["Category", playbook_alert["data"]["panel_status"]["case_rule_label"]],
                ["Title", playbook_alert["data"]["panel_status"]["entity_name"]],
                [
                    "Priority",
                    self.severity_links[
                        playbook_alert["data"]["panel_status"]["priority"]
                    ],
                ],
                ["Playbook Alert ID", playbook_alert["data"]["playbook_alert_id"]],
            ]
        )
        playbook_alert_name = str(
            "["
            + playbook_alert["data"]["panel_status"]["case_rule_label"]
            + "] "
            + playbook_alert["data"]["panel_status"]["entity_name"]
        )
        stix_external_ref = stix2.ExternalReference(
            source_name="Recorded Future",
            url=str(playbook_alert["data"]["panel_status"]["entity_name"]),
        )
        stix_incident = stix2.Incident(
            id=pycti.Incident.generate_id(
                playbook_alert_name, playbook_alert["data"]["panel_status"]["created"]
            ),
            name=playbook_alert_name,
            object_marking_refs=self.tlp,
            description=playbook_alert_description,
            created=playbook_alert["data"]["panel_status"]["created"],
            modified=playbook_alert["data"]["panel_status"]["updated"],
            allow_custom=True,
            severity=self.severity_links[
                playbook_alert["data"]["panel_status"]["priority"]
            ],
            incident_type=playbook_alert["data"]["panel_status"]["case_rule_label"],
            labels=[str(playbook_alert["data"]["panel_status"]["case_rule_label"])],
            external_references=[stix_external_ref],
            created_by_ref=self.author["id"],
        )
        if self._is_new_below_threshold(
            playbook_alert, stix_incident["id"], "code_repo_leakage"
        ):
            return
        bundle_objects.append(stix_incident)

        summary_content = ""
        summary_content = summary_content + "\n" + "## Repository : " + "\n"
        table_markdown = [
            [
                "id",
                playbook_alert["data"]["panel_evidence_summary"]["repository"]["id"],
            ],
            [
                "name",
                playbook_alert["data"]["panel_evidence_summary"]["repository"]["name"],
            ],
            [
                "owner_name",
                playbook_alert["data"]["panel_evidence_summary"]["repository"]["owner"][
                    "name"
                ],
            ],
        ]
        summary_content = summary_content + "\n" + make_markdown_table(table_markdown)

        for i in range(
            len(playbook_alert["data"]["panel_evidence_summary"]["evidence"])
        ):
            summary_content = summary_content + "\n ## Evidence " + str(i + 1)
            for key in playbook_alert["data"]["panel_evidence_summary"]["evidence"][i]:
                summary_content = summary_content + "\n" + "### " + key + "\n"
                if isinstance(
                    playbook_alert["data"]["panel_evidence_summary"]["evidence"][i][
                        key
                    ],
                    str,
                ):
                    summary_content = (
                        summary_content
                        + "\n"
                        + make_markdown_table(
                            [
                                [
                                    key,
                                    playbook_alert["data"]["panel_evidence_summary"][
                                        "evidence"
                                    ][i][key],
                                ]
                            ]
                        )
                    )
                else:
                    table_markdown = []
                    for j in range(
                        len(
                            playbook_alert["data"]["panel_evidence_summary"][
                                "evidence"
                            ][i][key]
                        )
                    ):
                        for subkey in playbook_alert["data"]["panel_evidence_summary"][
                            "evidence"
                        ][i][key][j]:
                            table_markdown.append(
                                [
                                    subkey,
                                    playbook_alert["data"]["panel_evidence_summary"][
                                        "evidence"
                                    ][i][key][j][subkey],
                                ]
                            )
                    if len(table_markdown) > 0:
                        summary_content = (
                            summary_content + "\n" + make_markdown_table(table_markdown)
                        )
        stix_note = stix2.Note(
            id=pycti.Note.generate_id(
                created=None,
                content=summary_content,
            ),
            object_marking_refs=self.tlp,
            abstract="# Evidence summary panel",
            content=summary_content,
            object_refs=[stix_incident.id],
            created_by_ref=self.author["id"],
        )
        bundle_objects.append(stix_note)
        bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True).serialize()
        self.helper.send_stix2_bundle(bundle, update=True, work_id=self.work_id)

    def create_incident_from_playbook_alert_identity_novel_exposures(
        self, playbook_alert
    ):
        bundle_objects = []
        subject = "NOT FOUND"
        if "entity_name" in playbook_alert["data"]["panel_status"]:
            subject = playbook_alert["data"]["panel_status"]["entity_name"]
        elif "subject" in playbook_alert["data"]["panel_evidence_summary"]:
            subject = playbook_alert["data"]["panel_evidence_summary"]["subject"]
        elif "username" in playbook_alert["data"]["panel_evidence_summary"]:
            subject = playbook_alert["data"]["panel_evidence_summary"]["username"]
        playbook_alert_description = make_markdown_table(
            [
                ["Panel", "Status"],
                ["Category", playbook_alert["data"]["panel_status"]["case_rule_label"]],
                ["Title", subject],
                [
                    "Priority",
                    self.severity_links[
                        playbook_alert["data"]["panel_status"]["priority"]
                    ],
                ],
                ["Playbook Alert ID", playbook_alert["data"]["playbook_alert_id"]],
            ]
        )
        playbook_alert_name = str(
            "["
            + playbook_alert["data"]["panel_status"]["case_rule_label"]
            + "] "
            + subject
        )
        stix_incident = stix2.Incident(
            id=pycti.Incident.generate_id(
                playbook_alert_name, playbook_alert["data"]["panel_status"]["created"]
            ),
            name=playbook_alert_name,
            object_marking_refs=self.tlp,
            description=playbook_alert_description,
            created=playbook_alert["data"]["panel_status"]["created"],
            modified=playbook_alert["data"]["panel_status"]["updated"],
            allow_custom=True,
            severity=self.severity_links[
                playbook_alert["data"]["panel_status"]["priority"]
            ],
            incident_type=playbook_alert["data"]["panel_status"]["case_rule_label"],
            labels=["Identity Novel Exposures"],
            created_by_ref=self.author["id"],
        )
        if self._is_new_below_threshold(
            playbook_alert, stix_incident["id"], "identity_novel_exposures"
        ):
            return
        bundle_objects.append(stix_incident)
        summary_content = ""
        summary_content = (
            summary_content
            + "\n"
            + "### Subject : "
            + playbook_alert["data"]["panel_evidence_summary"]["subject"]
            + "\n"
        )

        table_markdown = []
        for supkey in playbook_alert["data"]["panel_evidence_summary"]:
            if supkey == "exposed_secret":
                for key in playbook_alert["data"]["panel_evidence_summary"][
                    "exposed_secret"
                ]:
                    if key == "details":
                        if (
                            "properties"
                            in playbook_alert["data"]["panel_evidence_summary"][
                                "exposed_secret"
                            ]["details"]
                        ):
                            table_markdown.append(
                                [
                                    "properties",
                                    str(
                                        playbook_alert["data"][
                                            "panel_evidence_summary"
                                        ]["exposed_secret"]["details"]["properties"]
                                    ),
                                ]
                            )
                        if (
                            "clear_text_hint"
                            in playbook_alert["data"]["panel_evidence_summary"][
                                "exposed_secret"
                            ]["details"]
                        ):
                            table_markdown.append(
                                [
                                    "clear_text_hint",
                                    playbook_alert["data"]["panel_evidence_summary"][
                                        "exposed_secret"
                                    ]["details"]["clear_text_hint"],
                                ]
                            )
                    elif key == "hashes":
                        for subkey in playbook_alert["data"]["panel_evidence_summary"][
                            "exposed_secret"
                        ]["hashes"]:
                            table_markdown.append([subkey["algorithm"], subkey["hash"]])
                    else:
                        table_markdown.append(
                            [
                                key,
                                str(
                                    playbook_alert["data"]["panel_evidence_summary"][
                                        "exposed_secret"
                                    ][key]
                                ),
                            ]
                        )
            elif supkey == "compromised_host":
                table_markdownsub = [["Comprised", "Host"]]
                for subkey in playbook_alert["data"]["panel_evidence_summary"][
                    "compromised_host"
                ]:
                    table_markdownsub.append(
                        [
                            subkey,
                            playbook_alert["data"]["panel_evidence_summary"][
                                "compromised_host"
                            ][subkey],
                        ]
                    )
                summary_content = (
                    summary_content + "\n" + make_markdown_table(table_markdownsub)
                )
            elif supkey == "malware_family":
                table_markdownsub = [["Malware", "Family"]]
                for subkey in playbook_alert["data"]["panel_evidence_summary"][
                    "malware_family"
                ]:
                    table_markdownsub.append(
                        [
                            subkey,
                            playbook_alert["data"]["panel_evidence_summary"][
                                "malware_family"
                            ][subkey],
                        ]
                    )
                summary_content = (
                    summary_content + "\n" + make_markdown_table(table_markdownsub)
                )
            elif supkey == "infrastructure":
                table_markdownsub = [["Infrastructure", ""]]
                for subkey in playbook_alert["data"]["panel_evidence_summary"][
                    "infrastructure"
                ]:
                    table_markdownsub.append(
                        [
                            subkey,
                            playbook_alert["data"]["panel_evidence_summary"][
                                "infrastructure"
                            ][subkey],
                        ]
                    )
                    if subkey == "ip":
                        stix_ipv4address = stix2.IPv4Address(
                            value=playbook_alert["data"]["panel_evidence_summary"][
                                "infrastructure"
                            ][subkey],
                            object_marking_refs=self.tlp,
                            custom_properties={
                                "x_opencti_created_by_ref": self.author["id"]
                            },
                        )
                        stix_relationship = stix2.Relationship(
                            id=StixCoreRelationship.generate_id(
                                "related-to", stix_ipv4address.id, stix_incident.id
                            ),
                            relationship_type="related-to",
                            source_ref=stix_ipv4address.id,
                            target_ref=stix_incident.id,
                            created_by_ref=self.author["id"],
                            object_marking_refs=self.tlp,
                        )
                        bundle_objects.append(stix_ipv4address)
                        bundle_objects.append(stix_relationship)
                    summary_content = (
                        summary_content + "\n" + make_markdown_table(table_markdownsub)
                    )
            else:
                table_markdown.append(
                    [
                        supkey,
                        str(playbook_alert["data"]["panel_evidence_summary"][supkey]),
                    ]
                )
        summary_content = summary_content + "\n" + make_markdown_table(table_markdown)
        summary_content = (
            summary_content
            + "\n"
            + make_markdown_table(
                [
                    [
                        "dump name",
                        playbook_alert["data"]["panel_evidence_summary"]["dump"][
                            "name"
                        ],
                    ],
                    [
                        "dump description",
                        playbook_alert["data"]["panel_evidence_summary"]["dump"][
                            "description"
                        ],
                    ],
                ]
            )
        )
        stix_note = stix2.Note(
            id=pycti.Note.generate_id(
                created=None,
                content=summary_content,
            ),
            object_marking_refs=self.tlp,
            abstract="# Evidence summary panel",
            content=summary_content,
            object_refs=[stix_incident.id],
            created_by_ref=self.author["id"],
        )
        bundle_objects.append(stix_note)
        bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True).serialize()
        self.helper.send_stix2_bundle(bundle, update=True, work_id=self.work_id)

    def create_incident_from_playbook_alert_domain_abuse(self, playbook_alert):
        bundle_objects = []
        playbook_alert_description = make_markdown_table(
            [
                ["Panel", "Status"],
                ["Category", playbook_alert["data"]["panel_status"]["case_rule_label"]],
                ["Title", playbook_alert["data"]["panel_status"]["entity_name"]],
                [
                    "Priority",
                    self.severity_links[
                        playbook_alert["data"]["panel_status"]["priority"]
                    ],
                ],
                ["Playbook Alert ID", playbook_alert["data"]["playbook_alert_id"]],
            ]
        )
        playbook_alert_name = str(
            "["
            + playbook_alert["data"]["panel_status"]["case_rule_label"]
            + "] "
            + playbook_alert["data"]["panel_status"]["entity_name"]
        )

        stix_incident = stix2.Incident(
            id=pycti.Incident.generate_id(
                playbook_alert_name, playbook_alert["data"]["panel_status"]["created"]
            ),
            name=playbook_alert_name,
            object_marking_refs=self.tlp,
            description=playbook_alert_description,
            created=playbook_alert["data"]["panel_status"]["created"],
            modified=playbook_alert["data"]["panel_status"]["updated"],
            allow_custom=True,
            severity=self.severity_links[
                playbook_alert["data"]["panel_status"]["priority"]
            ],
            incident_type=playbook_alert["data"]["panel_status"]["case_rule_label"],
            labels=["Domain Abuse"],
            created_by_ref=self.author["id"],
        )
        if self._is_new_below_threshold(
            playbook_alert, stix_incident["id"], "domain_abuse"
        ):
            return
        bundle_objects.append(stix_incident)
        stix_url = stix2.DomainName(
            value=playbook_alert["data"]["panel_status"]["entity_name"],
            object_marking_refs=self.tlp,
            custom_properties={"x_opencti_created_by_ref": self.author["id"]},
        )
        stix_relationship = stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                "related-to", stix_url.id, stix_incident.id
            ),
            relationship_type="related-to",
            source_ref=stix_url.id,
            target_ref=stix_incident.id,
            created_by_ref=self.author["id"],
            object_marking_refs=self.tlp,
        )
        bundle_objects.append(stix_url)
        bundle_objects.append(stix_relationship)
        if len(playbook_alert["data"]["panel_evidence_whois"]["body"]) > 0:
            evidence_whois_content = "### Who is"
            for whois in playbook_alert["data"]["panel_evidence_whois"]["body"]:
                table_markdown = []
                for key in whois:
                    if key != "value":
                        table_markdown.append([key, str(whois[key])])
                for key in whois["value"]:
                    table_markdown.append([key, str(whois["value"][key])])
                evidence_whois_content = (
                    evidence_whois_content + "\n" + make_markdown_table(table_markdown)
                )
            stix_note = stix2.Note(
                id=pycti.Note.generate_id(
                    created=None,
                    content=evidence_whois_content,
                ),
                object_marking_refs=self.tlp,
                abstract="# Evidence WhoIs panel",
                content=evidence_whois_content,
                object_refs=[stix_incident.id],
                created_by_ref=self.author["id"],
            )
            bundle_objects.append(stix_note)
        if len(playbook_alert["data"]["panel_evidence_dns"]) > 0 and (
            len(playbook_alert["data"]["panel_evidence_dns"]["ip_list"]) > 0
            or len(playbook_alert["data"]["panel_evidence_dns"]["ns_list"]) > 0
            or len(playbook_alert["data"]["panel_evidence_dns"]["mx_list"]) > 0
        ):
            evidence_dns_content = ""
            if len(playbook_alert["data"]["panel_evidence_dns"]["ip_list"]) > 0:
                evidence_dns_content = "\n### IP List"
            for ip in playbook_alert["data"]["panel_evidence_dns"]["ip_list"]:
                table_markdown = []
                for key in ip:
                    table_markdown.append([key, str(ip[key])])
                evidence_dns_content = (
                    evidence_dns_content + "\n" + make_markdown_table(table_markdown)
                )
                stix_ipv4address = stix2.IPv4Address(
                    value=(str(ip["entity"])).replace("ip:", ""),
                    object_marking_refs=self.tlp,
                    custom_properties={"x_opencti_created_by_ref": self.author["id"]},
                )
                stix_relationship = stix2.Relationship(
                    id=StixCoreRelationship.generate_id(
                        "related-to", stix_ipv4address.id, stix_incident.id
                    ),
                    relationship_type="related-to",
                    source_ref=stix_ipv4address.id,
                    target_ref=stix_incident.id,
                    created_by_ref=self.author["id"],
                    object_marking_refs=self.tlp,
                )
                bundle_objects.append(stix_ipv4address)
                bundle_objects.append(stix_relationship)
            if len(playbook_alert["data"]["panel_evidence_dns"]["mx_list"]) > 0:
                evidence_dns_content = evidence_dns_content + "\n### MX List"
            for mx in playbook_alert["data"]["panel_evidence_dns"]["mx_list"]:
                table_markdown = []
                for key in mx:
                    table_markdown.append([key, str(mx[key])])
                evidence_dns_content = (
                    evidence_dns_content + "\n" + make_markdown_table(table_markdown)
                )
            if len(playbook_alert["data"]["panel_evidence_dns"]["ns_list"]) > 0:
                evidence_dns_content = evidence_dns_content + "\n### NS List"
            for ns in playbook_alert["data"]["panel_evidence_dns"]["ns_list"]:
                table_markdown = []
                for key in ns:
                    table_markdown.append([key, str(ns[key])])
                evidence_dns_content = (
                    evidence_dns_content + "\n" + make_markdown_table(table_markdown)
                )
                stix_domain = stix2.DomainName(
                    value=(str(ns["entity"])).replace("idn:", ""),
                    object_marking_refs=self.tlp,
                    custom_properties={"x_opencti_created_by_ref": self.author["id"]},
                )
                stix_relationship = stix2.Relationship(
                    id=StixCoreRelationship.generate_id(
                        "related-to", stix_domain.id, stix_incident.id
                    ),
                    relationship_type="related-to",
                    source_ref=stix_domain.id,
                    target_ref=stix_incident.id,
                    created_by_ref=self.author["id"],
                    object_marking_refs=self.tlp,
                )
                bundle_objects.append(stix_domain)
                bundle_objects.append(stix_relationship)
            stix_note = stix2.Note(
                id=pycti.Note.generate_id(
                    created=None,
                    content=evidence_dns_content,
                ),
                object_marking_refs=self.tlp,
                abstract="# Evidence DNS panel",
                content=evidence_dns_content,
                object_refs=[stix_incident.id],
                created_by_ref=self.author["id"],
            )
            bundle_objects.append(stix_note)

        panel_evidence_summary = playbook_alert["data"]["panel_evidence_summary"]
        if len(panel_evidence_summary) > 0 and (
            len(panel_evidence_summary["resolved_record_list"]) > 0
            or len(panel_evidence_summary["screenshots"]) > 0
        ):
            evidence_summary_content = "### Resolved records"
            for record in panel_evidence_summary["resolved_record_list"]:
                markdown_table = [["Key", "Value"]]
                for key in [
                    "entity",
                    "risk_score",
                    "criticality",
                    "record_type",
                    "context_list",
                ]:
                    # Set value to N/A if key is not present in the record
                    markdown_table.append([key, str(record.get(key, "N/A"))])
                evidence_summary_content += f"\n{make_markdown_table(markdown_table)}"

        bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True).serialize()
        self.helper.send_stix2_bundle(bundle, update=True, work_id=self.work_id)

    @staticmethod
    def _table_cell(value):
        """Keep a free text on one line so it cannot break a markdown table."""
        return " ".join(ENTITY_TAG.sub(r"\1", str(value)).replace("|", "/").split())

    def _third_party_risk_description(self, panel_status, assessments):
        description = make_markdown_table(
            [
                ["Attribute", "Value"],
                ["Priority", panel_status["priority"]],
                ["Status", panel_status["status"]],
                ["Company risk score", str(panel_status["risk_score"])],
                ["Company criticality", str(panel_status["entity_criticality"])],
                [
                    "Risk rules triggered",
                    self._table_cell(
                        ", ".join(t["name"] for t in panel_status["targets"]) or "None"
                    ),
                ],
            ]
        )
        if assessments:
            rows = [["Risk rule", "Level", "Evidence", "Added"]]
            for assessment in assessments:
                rows.append(
                    [
                        self._table_cell(assessment["risk_rule"]),
                        str(assessment["level"]),
                        self._table_cell(
                            (assessment.get("evidence") or {}).get("summary")
                            # some evidence comes without a summary: describe the rule
                            or (assessment.get("metadata") or {}).get(
                                "assessment_description"
                            )
                            or ""
                        ),
                        str(assessment["added"]),
                    ]
                )
            description += "\n### Current evidence\n" + make_markdown_table(rows)
        return description

    @staticmethod
    def _third_party_risk_log_lines(entry):
        lines = []
        for change in entry["changes"]:
            if change["type"] == "priority_change":
                lines.append(
                    f"Priority changed from {change['old']} to {change['new']}"
                )
            elif change["type"] == "assessment_change":
                for action in ("added", "removed"):
                    evidence = change.get(action)
                    if evidence:
                        text = (
                            f"Evidence {action}: {change.get('risk_attribute', '')} "
                            f"(level {evidence.get('level', '')}) "
                            f"{evidence.get('evidence_string', '')}"
                        )
                        # one line, so the text stays inside its bullet
                        lines.append(" ".join(ENTITY_TAG.sub(r"\1", text).split()))
        return lines

    def create_incident_from_playbook_alert_third_party_risk(self, playbook_alert):
        """One Incident per alert, targeting the supplier Organization."""
        data = playbook_alert["data"]
        panel_status = data["panel_status"]
        supplier = panel_status["entity_name"]
        name = "[Third-Party Risk] " + supplier
        incident_id = pycti.Incident.generate_id(name, panel_status["created"])

        if panel_status["status"] == "Dismissed":
            # Closed at Recorded Future: only update an Incident already imported
            if not self._incident_exists(incident_id):
                return
        elif self._is_new_below_threshold(
            playbook_alert, incident_id, "third_party_risk"
        ):
            return

        organization = stix2.Identity(
            id=pycti.Identity.generate_id(supplier, "organization"),
            name=supplier,
            identity_class="organization",
            created_by_ref=self.author["id"],
            # no marking: the supplier is a shared entity, a TLP would restrict it
            external_references=[
                stix2.ExternalReference(
                    source_name="Recorded Future",
                    external_id=panel_status["entity_id"],
                    url="https://app.recordedfuture.com/live/sc/entity/"
                    + panel_status["entity_id"],
                )
            ],
        )
        incident = stix2.Incident(
            id=incident_id,
            name=name,
            description=self._third_party_risk_description(
                panel_status, data["panel_evidence_summary"]["assessments"]
            ),
            created=panel_status["created"],
            modified=panel_status["updated"],
            allow_custom=True,
            severity=self.severity_links[panel_status["priority"]],
            incident_type="third-party-risk",
            labels=["Third-Party Risk"],
            external_references=[
                stix2.ExternalReference(
                    source_name="Recorded Future",
                    url="https://app.recordedfuture.com/portal/alerts/"
                    + data["playbook_alert_id"],
                )
            ],
            created_by_ref=self.author["id"],
            object_marking_refs=self.tlp,
        )
        targets = stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                "targets", incident.id, organization.id
            ),
            relationship_type="targets",
            source_ref=incident.id,
            target_ref=organization.id,
            created_by_ref=self.author["id"],
            object_marking_refs=self.tlp,
        )
        # the marking travels in the bundle, otherwise cleanup_inconsistent_bundle
        # drops it from every object as a missing reference
        bundle_objects = [self.author, organization, incident, targets]
        if self.tlp:
            bundle_objects.append(self.tlp)

        for entry in data["panel_log_v2"]:
            lines = self._third_party_risk_log_lines(entry)
            if not lines:
                continue
            # The entry id is in the content: the Note id stays stable on re-import
            content = f"Log entry {entry['id']} ({entry['created']})\n\n" + "\n".join(
                f"- {line}" for line in lines
            )
            bundle_objects.append(
                stix2.Note(
                    id=pycti.Note.generate_id(created=None, content=content),
                    abstract="Third-Party Risk history",
                    content=content,
                    created=entry["created"],
                    object_refs=[incident.id],
                    created_by_ref=self.author["id"],
                    object_marking_refs=self.tlp,
                )
            )

        bundle = stix2.Bundle(objects=bundle_objects, allow_custom=True).serialize()
        self.helper.send_stix2_bundle(
            bundle,
            update=True,
            work_id=self.work_id,
            cleanup_inconsistent_bundle=True,
        )
