import base64
import json
import re
import time
from datetime import datetime, timedelta

import requests
import stix2
from connector.settings import ConnectorSettings
from connectors_sdk import (
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)
from dateutil.parser import parse
from pycti import OpenCTIConnectorHelper, StixCoreRelationship

# file formats which can be attached to a report
REPORT_FILE_TYPES = {
    "pdf": "application/pdf",
    "md": "text/markdown",
}

# how many runs a failed report is retried for, a day with the default interval
MAX_REPORT_RETRIES = 288


class ReportHub:
    def __init__(self, config: ConnectorSettings, helper: OpenCTIConnectorHelper):
        self.config = config
        self.helper = helper
        rst_cfg = config.rst_report_hub
        self._downloader_config = {
            "base_url": rst_cfg.base_url.rstrip("/"),
            "api_key": rst_cfg.api_key.get_secret_value(),
            "connection_timeout": rst_cfg.connection_timeout,
            "read_timeout": rst_cfg.read_timeout,
            "retry_delay": rst_cfg.retry_delay,
            "proxy": rst_cfg.proxy,
            "retry_attempts": rst_cfg.retry_attempts,
            "import_start_date": rst_cfg.import_start_date
            or (datetime.today() - timedelta(days=7)).strftime("%Y%m%d"),
            "language": rst_cfg.language,
            "create_observables": rst_cfg.create_observables,
            "create_related_to": rst_cfg.create_related_to,
            "create_custom_ttps": rst_cfg.create_custom_ttps,
            "report_labels_disabled": self.labels_format_check(
                rst_cfg.report_labels_disabled
            ),
            "report_files": self.report_files_check(rst_cfg.report_files),
            "set_detection_flag": rst_cfg.set_detection_flag,
            "no_file_trigger_import": rst_cfg.no_file_trigger_import,
        }

    def labels_format_check(self, labels_str: str):
        labels = labels_str.split(",")
        # Ensures the label contains only lowercase letters, numbers, underscores, or hyphens
        label_pattern = re.compile(r"^[a-z0-9_-]+$")
        valid_labels = []
        for label in labels:
            label = label.strip()  # Remove any surrounding whitespace
            if not label:
                continue
            if label_pattern.fullmatch(label):  # Check if the label matches the pattern
                valid_labels.append(label)
            else:
                self.helper.connector_logger.warning(
                    "Invalid label format, skipping it", meta={"label": label}
                )
        return valid_labels

    def report_files_check(self, files: list[str]):
        formats = []
        for item in files:
            item = item.strip().lower()
            if item not in REPORT_FILE_TYPES:
                self.helper.connector_logger.warning(
                    "Unknown report file format, skipping it", meta={"format": item}
                )
            elif item not in formats:
                formats.append(item)
        return formats or ["pdf"]

    def extract_file_hashes(self, pattern: str):
        hashes = {}
        # Regular expression to match hash types and values
        hash_pattern = re.compile(
            r"file:hashes\.'?(MD5|SHA-1|SHA-256)'? ?= ?'([a-fA-F0-9]{32,64})'"
        )
        # Find all hash occurrences in the pattern
        matches = hash_pattern.findall(pattern)
        for hash_type, hash_value in matches:
            hashes[hash_type] = hash_value
        return hashes

    def create_observable(self, stix_indicator):
        ioc_type = stix_indicator.get("x_opencti_main_observable_type", "")
        shared = {
            "object_marking_refs": stix_indicator.get("object_marking_refs", []),
            "custom_properties": {
                "x_opencti_score": stix_indicator.get("x_opencti_score", []),
                "x_opencti_labels": stix_indicator.get("labels", []),
                "x_opencti_created_by_ref": stix_indicator.get("created_by_ref", ""),
                "x_opencti_external_references": stix_indicator.get(
                    "external_references", []
                ),
            },
        }
        if ioc_type == "IPv4-Addr":
            stix_observ = stix2.v21.IPv4Address(
                value=stix_indicator["pattern"].split("'")[1], **shared
            )
        elif ioc_type == "Domain-Name":
            stix_observ = stix2.v21.DomainName(
                value=stix_indicator["pattern"].split("'")[1], **shared
            )
        elif ioc_type == "Url":
            stix_observ = stix2.v21.URL(
                value=stix_indicator["pattern"].split("'")[1], **shared
            )
        elif ioc_type == "StixFile":
            stix_observ = stix2.v21.File(
                hashes=self.extract_file_hashes(stix_indicator["pattern"]), **shared
            )
        elif ioc_type == "Email-Addr":
            stix_observ = stix2.v21.EmailAddress(
                value=stix_indicator["pattern"].split("'")[1], **shared
            )
        else:
            stix_observ = None
        if stix_observ:
            based_on = stix2.v21.Relationship(
                id=StixCoreRelationship.generate_id(
                    "based-on", stix_indicator["id"], stix_observ["id"]
                ),
                source_ref=stix_indicator["id"],
                relationship_type="based-on",
                target_ref=stix_observ["id"],
                **shared,
            )
        else:
            based_on = None
        return stix_observ, based_on

    def _combine_report_and_send(self, stix_bundle, x_opencti_files, report_id):
        # Parse the STIX bundle
        self.helper.connector_logger.info(
            "Processing STIX bundle from RST Report Hub",
            meta={"report_id": report_id},
        )
        parsed_bundle = json.loads(stix_bundle)
        stix_bundle_main = []
        message = f"Importing {report_id}"
        observ_ids = []
        observ_rel_ids = []
        rel_to_ids = []
        removed_ids = []
        for entry in parsed_bundle.get("objects", []):
            if entry.get("type", "") == "indicator":
                # create an observable for every indicator
                # if a user selects that option
                if self._downloader_config["create_observables"]:
                    observ_obj, based_on = self.create_observable(entry)
                    if observ_obj and based_on:
                        stix_bundle_main.append(observ_obj)
                        observ_ids.append(observ_obj.id)
                        stix_bundle_main.append(based_on)
                        observ_rel_ids.append(based_on.id)
                # set x_opencti_detection flag to true for indicators if selected in the config
                if self._downloader_config["set_detection_flag"]:
                    entry["x_opencti_detection"] = True
            # remove related-to relationships from the bundle
            # if a user selects that option
            elif (
                entry.get("type", "") == "relationship"
                and entry.get("relationship_type", "") == "related-to"
                and not self._downloader_config["create_related_to"]
            ):
                rel_to_ids.append(entry["id"])
                continue
            # remove custom TTPs that are not yet present in MITRE ATT&CK®
            # if user selects that option
            elif (
                entry.get("type", "") == "attack-pattern"
                and "x_mitre_id" not in entry
                and not self._downloader_config["create_custom_ttps"]
            ):
                rel_to_ids.append(entry["id"])
                removed_ids.append(entry["id"])
                continue
            # attach the report files
            elif entry.get("type", "") == "report":
                # Remove disabled labels from entry['lables']
                entry["labels"] = [
                    label
                    for label in entry.get("labels", [])
                    if label not in self._downloader_config["report_labels_disabled"]
                ]
                if x_opencti_files:
                    entry["x_opencti_files"] = x_opencti_files
                else:
                    message = f"{message}. No report file found."
            stix_bundle_main.append(entry)
        # add observables and based_on rels to the report
        # fix report references
        if (
            self._downloader_config["create_observables"]
            or not self._downloader_config["create_related_to"]
            or not self._downloader_config["create_custom_ttps"]
        ):
            new_object_refs = []
            for entry in stix_bundle_main:
                if entry.get("type", "") == "report":
                    for obj_id in observ_ids:
                        new_object_refs.append(obj_id)
                    for obj_id in observ_rel_ids:
                        new_object_refs.append(obj_id)
                    for obj_id in entry["object_refs"]:
                        if obj_id not in rel_to_ids:
                            new_object_refs.append(obj_id)
                    entry["object_refs"] = new_object_refs
        # cleanup after deletion of objects
        if len(removed_ids) > 0:
            stix_bundle_main = [
                entry
                for entry in stix_bundle_main
                if not (
                    entry.get("type") == "relationship"
                    and (
                        entry.get("source_ref") in removed_ids
                        or entry.get("target_ref") in removed_ids
                    )
                )
                and not (entry.get("id") in removed_ids)
            ]
        work_id = self.helper.api.work.initiate_work(self.helper.connect_id, message)
        try:
            self._send_stix_data(work_id, stix_bundle_main)
        except Exception:
            self.helper.api.work.to_processed(
                work_id, f"Failed to import {report_id}", in_error=True
            )
            raise
        self.helper.api.work.to_processed(work_id, message)
        self.helper.connector_logger.info(
            "Processed objects from RST Report Hub",
            meta={"report_id": report_id, "count": len(stix_bundle_main)},
        )

    def _get(self, headers, params):
        """Call the reports API. Without a proxy setting, `requests` uses the
        HTTP_PROXY, HTTPS_PROXY and NO_PROXY environment variables."""
        proxy = self._downloader_config["proxy"]
        return requests.get(
            self._downloader_config["base_url"] + "/reports",
            headers=headers,
            params=params,
            timeout=(
                self._downloader_config["connection_timeout"],
                self._downloader_config["read_timeout"],
            ),
            # given per request: the environment overrides `Session.proxies`
            proxies={"http": proxy, "https": proxy} if proxy else None,
        )

    def _fetch_file(self, headers, report_id, file_format):
        """Download a report file. Returns None if there is no such file."""
        meta = {"report_id": report_id, "format": file_format}
        self.helper.connector_logger.debug("Fetching report file", meta=meta)
        try:
            response = self._get(headers, {"id": report_id, "format": file_format})
            if response.status_code == 404:
                self.helper.connector_logger.info(
                    "Report file not available, skipping it", meta=meta
                )
                return None
            response.raise_for_status()
        except requests.exceptions.RequestException as ex:
            self.helper.connector_logger.warning(
                "Failed to download report file, skipping it",
                meta={**meta, "error": str(ex)},
            )
            return None
        if not response.content.strip():
            self.helper.connector_logger.warning(
                "Report file is empty, skipping it", meta=meta
            )
            return None
        return {
            "name": f"{report_id}.{file_format}",
            "mime_type": REPORT_FILE_TYPES[file_format],
            "data": base64.b64encode(response.content).decode("utf-8"),
            # the report is already processed: by default, do not let the import
            # connectors parse the file and create a draft from it
            "no_trigger_import": self._downloader_config["no_file_trigger_import"],
        }

    def _fetch_files(self, headers, report_id):
        formats = self._downloader_config["report_files"]
        files = [self._fetch_file(headers, report_id, item) for item in formats]
        return [item for item in files if item]

    def _import_report(self, headers, report_id, lang):
        """Import one report. Returns None if it has to be retried later,
        otherwise whether all its files were attached."""
        try:
            self.helper.connector_logger.debug(
                "Fetching STIX", meta={"report_id": report_id}
            )
            response = self._get(
                headers, {"id": report_id, "format": "stix", "lang": lang}
            )
            response.raise_for_status()
            files = self._fetch_files(headers, report_id)
            self._combine_report_and_send(response.content, files, report_id)
            return len(files) == len(self._downloader_config["report_files"])
        except Exception as ex:
            # one broken report must not stop the others
            self.helper.connector_logger.warning(
                "Could not import report, it will be retried",
                meta={"report_id": report_id, "error": str(ex)},
            )
            return None

    def _import_reports(self, headers, report_ids, failed):
        """Import reports. Returns the finished ones as {report id: whether all
        files were attached} and the ones to retry as {report id: attempts}."""
        lang = self._downloader_config["language"]
        done = {}
        failed = dict(failed)
        for report_id in report_ids:
            has_all_files = self._import_report(headers, report_id, lang)
            if has_all_files is not None:
                failed.pop(report_id, None)
                done[report_id] = has_all_files
                continue
            failed[report_id] = failed.get(report_id, 0) + 1
            if failed[report_id] > MAX_REPORT_RETRIES:
                self.helper.connector_logger.error(
                    "Giving up on report",
                    meta={"report_id": report_id, "retries": MAX_REPORT_RETRIES},
                )
                del failed[report_id]
                # finished too: it is tried again only if RST Cloud changes it
                done[report_id] = True
        return done, failed

    @staticmethod
    def _api_error(ex, status):
        """Return the SDK error which tells the reason in OpenCTI."""
        if status == 401:
            return ProviderApiAuthenticationError
        if status == 403:
            return ProviderApiAuthorizationError
        if status == 429:
            return ProviderApiRateLimitError
        if status and status >= 500:
            return ProviderApiServerError
        if isinstance(ex, requests.exceptions.Timeout):
            return ProviderApiTimeoutError
        if isinstance(ex, requests.exceptions.ConnectionError):
            return ProviderApiConnectionError
        return ProviderApiUnknownError

    def _fetch_report_list(self, headers, import_date):
        """Return the reports of a day. Raises a ProviderApiError on failure."""
        retry_attempts = self._downloader_config["retry_attempts"]
        retry_delay = self._downloader_config["retry_delay"]
        for attempt in range(1, retry_attempts + 1):
            try:
                response = self._get(
                    headers,
                    {
                        "date": import_date,
                        "lang": self._downloader_config["language"],
                    },
                )
                if response.status_code == 404:
                    self.helper.connector_logger.info(
                        "No reports found for the date", meta={"date": import_date}
                    )
                    return []
                response.raise_for_status()
                return response.json()
            except requests.exceptions.RequestException as ex:
                status = ex.response.status_code if ex.response is not None else None
                # another try does not help with a wrong API key or request
                permanent = status and 400 <= status < 500 and status not in (408, 429)
                if permanent or attempt == retry_attempts:
                    # makes the run fail, so the error is visible in OpenCTI
                    raise self._api_error(ex, status)(
                        f"Failed to fetch reports for {import_date}: {ex}"
                    ) from ex
                self.helper.connector_logger.warning(
                    "Failed to fetch the list of reports, retrying",
                    meta={
                        "date": import_date,
                        "retry_delay": retry_delay,
                        "error": str(ex),
                    },
                )
                time.sleep(retry_delay)

    def _fetch_and_process_data(self):
        state = self.helper.get_state() or {}
        # to use as string
        import_date = state.get(
            "import_date", self._downloader_config["import_start_date"]
        )
        # {report id: content hash}, see below when the hash is None.
        # Older versions saved a list of ids, without the hashes
        imported = state.get("imported_reports", {})
        if not isinstance(imported, dict):
            imported = dict.fromkeys(imported)
        # imported, but a file was missing
        incomplete = state.get("incomplete_reports", [])
        failed = state.get("failed_reports", {})
        headers = {
            "User-Agent": "opencti_rst_report_hub",
            "Content-Type": "application/json",
            "x-api-key": self._downloader_config["api_key"],
        }
        # to compare dates, import_date is not always today
        import_date_parsed = parse(import_date)
        today = parse(datetime.now().strftime("%Y%m%d"))

        reports = self._fetch_report_list(headers, import_date)
        # the hash changes when RST Cloud corrects a report
        hashes = {
            report["id"]: report.get("content_hash")
            for report in reports
            if report.get("id")
        }
        # older versions saved only the number of the imported reports
        if "imported_reports" not in state and state.get("report_count", 0) >= len(
            hashes
        ):
            imported = dict.fromkeys(hashes)
        new_ids = [
            item
            for item, content_hash in hashes.items()
            if item not in imported
            or (imported[item] is not None and imported[item] != content_hash)
        ]
        if not new_ids:
            self.helper.connector_logger.info(
                "No new or changed reports", meta={"date": import_date}
            )
        # reports which failed in the previous runs, of any day
        retries = [item for item in failed if item not in new_ids]
        attempted = retries + new_ids
        done, failed = self._import_reports(headers, attempted, failed)

        # Without a hash, a report is imported again the next day: the API did not
        # return a hash or the import failed
        imported = {item: imported.get(item) for item in hashes}
        for item in attempted:
            if item in imported:
                imported[item] = hashes[item] if item in done else None
        incomplete = [
            item for item in hashes if not done.get(item, item not in incomplete)
        ]

        if import_date_parsed < today:
            # next time start downloading the next day
            import_date = (import_date_parsed + timedelta(days=1)).strftime("%Y%m%d")
            # the list of the next day has the reports changed today too
            imported = {
                item: value
                for item, value in imported.items()
                if value and item not in incomplete
            }
            incomplete = []
        # saved after the import, an interrupted run is repeated
        self.helper.set_state(
            {
                "import_date": import_date,
                "imported_reports": imported,
                "incomplete_reports": incomplete,
                "failed_reports": failed,
            }
        )

    def _send_stix_data(self, work_id, report_bundle):
        bundle = stix2.v21.Bundle(objects=report_bundle, allow_custom=True)
        self.helper.send_stix2_bundle(
            bundle=bundle.serialize(), work_id=work_id, cleanup_inconsistent_bundle=True
        )

    def run(self):
        self.helper.connector_logger.info("Starting RST Report Hub connector")
        self.helper.schedule_process(
            message_callback=self._fetch_and_process_data,
            duration_period=self.config.connector.duration_period.total_seconds(),
        )
