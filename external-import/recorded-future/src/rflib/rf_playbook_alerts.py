import datetime
import threading

import pycti
import pytz
import stix2
from pycti import StixCoreRelationship

from .constants import SUPPORTED_PLAYBOOK_ALERT_CATEGORIES, TLP_MAP
from .ioc_extractor import extract_iocs
from .utils import is_ip_v4_address, make_markdown_table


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
        debug,
        tlp,
        extract_iocs_from_text=False,
    ):
        threading.Thread.__init__(self)
        self.helper = helper
        self.extract_iocs_from_text = extract_iocs_from_text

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
        self.debug_var = debug

        self.playbook_alert_priority_threshold = {
            "identity_novel_exposures": self.threshold_identity_novel_exposure,
            "domain_abuse": self.threshold_domain_abuse,
            "code_repo_leakage": self.threshold_code_repo_leakage,
            "cyber_vulnerability": self.threshold_cyber_vulnerability,
        }

        self.api_recorded_future = rf_alerts_api

        self.severity_links = {
            "High": "high",
            "Moderate": "medium",
            "Informational": "low",
        }

        # option categories is empty means all supported categories
        if not categories:
            self.playbook_categories = SUPPORTED_PLAYBOOK_ALERT_CATEGORIES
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
        for playbook_type in self.playbook_categories:
            self.api_recorded_future.playbook_alerts_summaries = []
            if (
                current_state is not None
                and str("last_playbook_alerts_run_" + playbook_type) in current_state
            ):
                current_state_datetime = datetime.datetime.strptime(
                    current_state[str("last_playbook_alerts_run_" + playbook_type)],
                    "%Y-%m-%dT%H:%M:%S",
                )
                self.api_recorded_future.get_playbook_id(
                    category=playbook_type,
                    trigger_from=current_state_datetime.strftime("%Y-%m-%dT%H:%M:%S"),
                    trigger_to=timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
                    priority_threshold=self.playbook_alert_priority_threshold[
                        playbook_type
                    ],
                )
            else:
                self.api_recorded_future.get_playbook_id(
                    category=playbook_type,
                    trigger_from=(
                        datetime.datetime.today() - datetime.timedelta(days=1)
                    ).strftime("%Y-%m-%dT%H:%M:%S"),
                    trigger_to=timestamp.strftime("%Y-%m-%dT%H:%M:%S"),
                    priority_threshold=self.playbook_alert_priority_threshold[
                        playbook_type
                    ],
                )

            for plb_alert in self.api_recorded_future.playbook_alerts_summaries:
                try:
                    self.helper.connector_logger.info(
                        plb_alert.title + " - " + plb_alert.playbook_alert_id
                    )
                    playbook_alert = (
                        self.api_recorded_future.get_complete_playbook_alert(plb_alert)
                    )
                    if playbook_alert["data"]["panel_status"]["status"] != "Dismissed":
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
                    else:
                        self.debug(
                            str("Dismissed : ")
                            + playbook_alert["data"]["playbook_alert_id"]
                        )
                except Exception as err:
                    self.helper.connector_logger.error(err)
                self.update_state(plb_alert.category)

        for playbook_type in self.playbook_categories:
            self.update_state(playbook_type)

        message = (
            f"{self.helper.connect_name} connector successfully run for Playbook Alerts"
        )
        self.helper.api.work.to_processed(self.work_id, message)

    def _create_observable(self, ioc):
        """
        Observable of an extracted IOC (see `extract_iocs`). Hashes are not
        supported: in these alerts they are credentials or keys, not file hashes.
        """
        custom_properties = {"x_opencti_created_by_ref": self.author["id"]}
        if ioc["type"] == "URL":
            return stix2.URL(
                value=ioc["name"],
                object_marking_refs=self.tlp,
                custom_properties=custom_properties,
            )
        if ioc["type"] == "IpAddress" and is_ip_v4_address(ioc["name"]):
            return stix2.IPv4Address(
                value=ioc["name"],
                object_marking_refs=self.tlp,
                custom_properties=custom_properties,
            )
        if ioc["type"] == "InternetDomainName":
            return stix2.DomainName(
                value=ioc["name"],
                object_marking_refs=self.tlp,
                custom_properties=custom_properties,
            )
        return None

    @staticmethod
    def _iter_strings(value, skipped_keys=()):
        """Yield every string of a nested evidence, except the ones under `skipped_keys`."""
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for key, item in value.items():
                if key not in skipped_keys:
                    yield from RecordedFuturePlaybookAlertConnector._iter_strings(
                        item, skipped_keys
                    )
        elif isinstance(value, list):
            for item in value:
                yield from RecordedFuturePlaybookAlertConnector._iter_strings(
                    item, skipped_keys
                )

    def _add_evidence_iocs(
        self, bundle_objects, stix_incident, evidence, skipped_keys=()
    ):
        """
        When enabled, add the IOCs found in the evidence of an alert as observables
        related to the incident. `skipped_keys` are never read: they hold secrets
        (exposed credentials) which must not become observables.
        """
        if not self.extract_iocs_from_text:
            return
        existing_ids = {obj["id"] for obj in bundle_objects}
        for text in self._iter_strings(evidence, skipped_keys):
            for ioc in extract_iocs(text):
                observable = self._create_observable(ioc)
                if observable is None or observable.id in existing_ids:
                    continue
                existing_ids.add(observable.id)
                bundle_objects.append(observable)
                bundle_objects.append(
                    stix2.Relationship(
                        id=StixCoreRelationship.generate_id(
                            "related-to", observable.id, stix_incident.id
                        ),
                        relationship_type="related-to",
                        source_ref=observable.id,
                        target_ref=stix_incident.id,
                        created_by_ref=self.author["id"],
                        object_marking_refs=self.tlp,
                    )
                )

    def debug(self, text):
        if self.debug_var:
            self.helper.connector_logger.error(text)

    def update_state(self, playbook_type):
        timestamp_checkpoint = datetime.datetime.now(pytz.timezone("UTC"))
        current_state = self.helper.get_state() or {}
        if (
            current_state is not None
            and str("last_playbook_alerts_run_" + playbook_type) in current_state
        ):
            last_playbook_alerts_run = timestamp_checkpoint.strftime(
                "%Y-%m-%dT%H:%M:%S"
            )

            current_state.update(
                {"last_playbook_alerts_run_" + playbook_type: last_playbook_alerts_run}
            )
            self.helper.set_state(current_state)
        else:
            last_playbook_alerts_run = timestamp_checkpoint.strftime(
                "%Y-%m-%dT%H:%M:%S"
            )

            current_state = self.helper.get_state() or {}
            current_state.update(
                {"last_playbook_alerts_run_" + playbook_type: last_playbook_alerts_run}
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
        # The owner is a GitHub login, which is an account: an Identity of the same
        # name would be merged with an organization.
        owner_login = playbook_alert["data"]["panel_evidence_summary"]["repository"][
            "owner"
        ].get("name")
        if owner_login:
            stix_owner = stix2.UserAccount(
                user_id=owner_login,
                account_login=owner_login,
                account_type="github",
                object_marking_refs=self.tlp,
                custom_properties={"x_opencti_created_by_ref": self.author["id"]},
            )
            bundle_objects.append(stix_owner)
            bundle_objects.append(
                stix2.Relationship(
                    id=StixCoreRelationship.generate_id(
                        "related-to", stix_owner.id, stix_incident.id
                    ),
                    relationship_type="related-to",
                    source_ref=stix_owner.id,
                    target_ref=stix_incident.id,
                    created_by_ref=self.author["id"],
                    object_marking_refs=self.tlp,
                )
            )
        self._add_evidence_iocs(
            bundle_objects,
            stix_incident,
            playbook_alert["data"]["panel_evidence_summary"],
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
        # The exposed secret is the monitored organization's own credential
        self._add_evidence_iocs(
            bundle_objects,
            stix_incident,
            playbook_alert["data"]["panel_evidence_summary"],
            skipped_keys=("exposed_secret",),
        )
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
