import csv
import ipaddress
import os
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import shuffle

import stix2
from greynoise.api import APIConfig, FileResult, GreyNoise
from greynoise.exceptions import RateLimitError, RequestFailure
from pycti import Indicator, OpenCTIConnectorHelper, StixCoreRelationship

from .config_loader import FEED_SCOPE_ORDER, ConfigLoader

INTEGRATION_NAME = "opencti-feed-v5.0"
FEED_PROFILE = "opencti@1"
CALLBACK_PROFILE = "opencti-callback@3"
CALLBACK_STATE_KEY = "callback_most_recent_last_seen"
FEED_FORMAT = "csv"
# Three STIX objects per IP. Stay under the platform bundle guidance of
# about 10,000 objects by flushing a completed IP at this boundary.
BUNDLE_BATCH_SIZE = 9999
MAX_PROVISION_ATTEMPTS = 5
DEFAULT_RETRY_AFTER_SECONDS = 60
FILE_TIMEOUT = (30, 600)
# Number of indicator patterns checked per platform lookup.
PATTERN_LOOKUP_BATCH_SIZE = 200

CALLBACK_STAGE_LABELS = {
    "stage2": ("gn-callback-stage: stage 2", "#E5484D"),
    "stage1": ("gn-callback-stage: stage 1", "#F5A623"),
    "unconfirmed": ("gn-callback-stage: unconfirmed", "#A6A09F"),
}

TRUST_LEVEL_LABELS = {
    "1": ("gn-trust-level: reasonably ignore", "#90D5FF"),
    "2": ("gn-trust-level: commonly seen", "#57B9FF"),
    "3": ("gn-trust-level: context only", "#94A3B8"),
}


class GreyNoiseFeedConnector:
    def __init__(self, config: ConfigLoader, helper: OpenCTIConnectorHelper):
        self.config = config
        self.helper = helper

        self.identity = self.helper.api.identity.create(
            type="Organization",
            name="GreyNoise Feed",
            description="GreyNoise collects and analyzes untargeted, widespread, "
            "and opportunistic scan and attack activity that reaches every server directly connected to the Internet.",
            x_opencti_reliability="B - Usually reliable",
            x_opencti_organization_type="vendor",
        )

        # Cache for label
        self.labels_cache = {}
        # IPs sent by the scanner feed during the current run
        self.imported_ips = set()

    def get_feed_query(self, feed_type: str, feed_scope: str | None = "greynoise"):
        query = ""
        if feed_type.lower() not in [
            "benign",
            "malicious",
            "suspicious",
            "benign+malicious",
            "benign+suspicious+malicious",
            "malicious+suspicious",
            "all",
        ]:
            self.helper.connector_logger.error(
                "Value for feed_type is not valid",
                {
                    "feed_type": feed_type,
                    "valid_options": [
                        "benign",
                        "malicious",
                        "suspicious",
                        "benign+malicious",
                        "benign+suspicious+malicious",
                        "malicious+suspicious",
                        "all",
                    ],
                },
            )
            sys.exit(1)
        elif feed_type.lower() == "benign":
            query = "last_seen_benign:24h classification:benign"
        elif feed_type.lower() == "malicious":
            query = "last_seen_malicious:24h classification:malicious"
        elif feed_type.lower() == "suspicious":
            query = "last_seen_suspicious:24h classification:suspicious"
        elif feed_type.lower() == "benign+malicious":
            query = (
                "(last_seen_malicious:24h classification:malicious) OR "
                "(last_seen_benign:24h classification:benign)"
            )
        elif feed_type.lower() == "malicious+suspicious":
            query = (
                "(last_seen_malicious:24h classification:malicious) OR "
                "(last_seen_suspicious:24h classification:suspicious)"
            )
        elif feed_type.lower() == "benign+suspicious+malicious":
            query = (
                "(last_seen_malicious:24h classification:malicious) OR "
                "(last_seen_suspicious:24h classification:suspicious) OR "
                "(last_seen_benign:24h classification:benign)"
            )
        elif feed_type.lower() == "all":
            query = "last_seen:24h"

        return self._apply_feed_scope(query, feed_scope)

    def _apply_feed_scope(self, query: str, feed_scope: str | None) -> str:
        """AND a workspace_label clause onto the feed query.

        The default scope, greynoise alone, leaves the query unchanged.
        """

        if feed_scope is None or not str(feed_scope).strip():
            return query
        parts = [part.strip().lower() for part in str(feed_scope).split("+")]
        if (
            not parts
            or any(part not in FEED_SCOPE_ORDER for part in parts)
            or len(parts) != len(set(parts))
        ):
            self.helper.connector_logger.error(
                "Value for feed_scope is not valid",
                {"feed_scope": feed_scope, "valid_options": list(FEED_SCOPE_ORDER)},
            )
            sys.exit(1)
        selected = [scope for scope in FEED_SCOPE_ORDER if scope in parts]
        if selected == ["greynoise"]:
            return query
        labels = " OR ".join(f"workspace_label:{scope}" for scope in selected)
        grouped_query = f"({query})" if " OR " in query else query
        return f"({grouped_query} AND ({labels}))"

    def _process_labels(
        self, classification: str, actor: str, trust_level: str, provider: str
    ) -> list:
        """Create GreyNoise classification, actor, trust, and provider labels."""

        self.all_labels = []
        actor = (actor or "").strip()
        provider = (provider or "").strip()

        if classification == "benign":
            self._create_custom_label("gn-classification: benign", "#06c93a")
            if actor:
                self._create_custom_label(f"gn-benign-actor: {actor}", "#06c93a")
        elif classification == "unknown":
            self._create_custom_label("gn-classification: unknown", "#a6a09f")
        elif classification == "malicious":
            self._create_custom_label("gn-classification: malicious", "#ff8178")
        elif classification == "suspicious":
            self._create_custom_label("gn-classification: suspicious", "#e3d922")

        trust_label = TRUST_LEVEL_LABELS.get(trust_level)
        if trust_label is not None:
            label_name, label_color = trust_label
            self._create_custom_label(label_name, label_color)
            if provider:
                self._create_custom_label(f"gn-provider: {provider}", label_color)

        return self.all_labels

    def _create_custom_label(self, name_label: str, color_label: str):
        """
        This method allows you to create a custom label, using the OpenCTI API.

        :param name_label: A parameter giving the name of the label.
        :param color_label: A parameter giving the color of the label.

        Leading and trailing whitespace is removed before the label is looked up
        or created, so a stray space never produces a second, near-identical label.
        """

        name_label = name_label.strip()
        if not name_label:
            return

        if name_label in self.labels_cache:
            self.all_labels.append(self.labels_cache[name_label]["value"])
        else:
            new_custom_label = self.helper.api.label.read_or_create_unchecked(
                value=name_label, color=color_label
            )
            if new_custom_label is None:
                self.helper.connector_logger.error(
                    "[ERROR] The label could not be created. "
                    "If your connector does not have the permission to create labels, "
                    "please create it manually before launching",
                    {"name_label": name_label},
                )
            else:
                self.labels_cache[name_label] = new_custom_label
                self.all_labels.append(new_custom_label["value"])

    def _get_indicator_score(self, classification):
        if classification == "malicious":
            score = self.config.greynoise_feed.indicator_score_malicious
        elif classification == "suspicious":
            score = self.config.greynoise_feed.indicator_score_suspicious
        else:
            score = self.config.greynoise_feed.indicator_score_benign

        return score

    @staticmethod
    def _parse_timestamp(value: str) -> datetime | None:
        text = (value or "").strip()
        if not text:
            return None
        normalized = text.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    @staticmethod
    def _stix_timestamp(value: datetime) -> str:
        return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _convert_row(self, row: dict, checkpoint: datetime):
        """Convert one opencti@1 CSV row into STIX objects.

        Returns ``("import", objects, last_seen)``, ``("skip", None, None)``
        when the row is older than the checkpoint, or ``("invalid", None, None)``.
        """

        ip = (row.get("ip") or "").strip()
        classification = (row.get("classification") or "").strip()
        actor = (row.get("actor") or "").strip()
        trust_level = (row.get("bsi.trust_level") or "").strip()
        provider = (row.get("bsi.name") or "").strip()
        last_seen = self._parse_timestamp(row.get("last_seen") or "")
        first_seen = self._parse_timestamp(row.get("first_seen") or "")

        if not ip or not classification or last_seen is None:
            return "invalid", None, None
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            self.helper.connector_logger.warning(
                "GreyNoise feed row is not an IPv4 address and will be skipped",
                {"ip": ip},
            )
            return "invalid", None, None
        if last_seen <= checkpoint:
            return "skip", None, None

        created = self._stix_timestamp(first_seen or last_seen)
        description = (
            "Internet Scanning IP detected by GreyNoise with classification `"
            + classification
            + "`."
        )
        pattern = "[ipv4-addr:value = '" + ip + "']"
        labels = self._process_labels(classification, actor, trust_level, provider)
        score = self._get_indicator_score(classification)
        external_reference = stix2.ExternalReference(
            source_name="GreyNoise Feed",
            url="https://viz.greynoise.io/ip/" + ip,
        )
        stix_indicator = stix2.Indicator(
            id=Indicator.generate_id(pattern),
            name=ip,
            description=description,
            created_by_ref=self.identity["standard_id"],
            pattern_type="stix",
            pattern=pattern,
            external_references=[external_reference],
            object_marking_refs=[stix2.TLP_GREEN],
            labels=labels,
            created=created,
            custom_properties={
                "x_opencti_score": score,
                "x_opencti_main_observable_type": "IPv4-Addr",
            },
        )
        stix_observable = stix2.IPv4Address(
            type="ipv4-addr",
            value=ip,
            object_marking_refs=[stix2.TLP_GREEN],
            custom_properties={
                "x_opencti_description": description,
                "x_opencti_score": score,
                "created_by_ref": self.identity["standard_id"],
                "labels": labels,
                "external_references": [external_reference],
            },
        )

        stix_relationship = stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                "based-on", stix_indicator.id, stix_observable.id
            ),
            relationship_type="based-on",
            source_ref=stix_indicator.id,
            target_ref=stix_observable.id,
            created_by_ref=self.identity["standard_id"],
            object_marking_refs=[stix2.TLP_GREEN],
        )
        return (
            "import",
            [stix_indicator, stix_observable, stix_relationship],
            last_seen,
        )

    def _send_batch(
        self,
        work_id,
        entities,
        relationships,
        work_name="GreyNoise Feed - Scanner IP Import",
    ):
        if not entities:
            return work_id
        if work_id is None:
            work_id = self.helper.api.work.initiate_work(
                self.helper.connect_id,
                work_name,
            )
        shuffle(relationships)
        bundle = self.helper.stix2_create_bundle(entities + relationships)
        self.helper.send_stix2_bundle(bundle, work_id=work_id)
        self.helper.connector_logger.info(
            "Submitted GreyNoise feed bundle",
            {"objects": len(entities) + len(relationships)},
        )
        return work_id

    def _import_csv(self, csv_path: Path, checkpoint: datetime):
        """Stream the CSV into STIX bundles. Returns imported count and watermark."""

        imported = 0
        skipped = 0
        invalid = 0
        watermark = checkpoint
        entities = []
        relationships = []
        work_id = None

        with csv_path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            columns = reader.fieldnames or []
            if "ip" not in columns or "last_seen" not in columns:
                self.helper.connector_logger.error(
                    "GreyNoise feed CSV is missing required columns",
                    {"columns": columns},
                )
                raise ValueError("GreyNoise feed CSV is missing required columns")
            for row in reader:
                if not any((value or "").strip() for value in row.values()):
                    continue
                try:
                    status, objects, last_seen = self._convert_row(row, checkpoint)
                except Exception as err:
                    invalid += 1
                    self.helper.connector_logger.warning(
                        "GreyNoise feed row could not be converted",
                        {"ip": (row.get("ip") or "").strip(), "error": str(err)},
                    )
                    continue
                if status == "skip":
                    skipped += 1
                    continue
                if status != "import" or not objects:
                    invalid += 1
                    continue
                entities.extend(objects[:2])
                relationships.append(objects[2])
                self.imported_ips.add((row.get("ip") or "").strip())
                imported += 1
                if last_seen > watermark:
                    watermark = last_seen
                if len(entities) + len(relationships) >= BUNDLE_BATCH_SIZE:
                    work_id = self._send_batch(work_id, entities, relationships)
                    entities = []
                    relationships = []

        work_id = self._send_batch(work_id, entities, relationships)
        self.helper.connector_logger.info(
            "GreyNoise feed CSV processed",
            {"imported": imported, "skipped": skipped, "invalid": invalid},
        )
        if invalid:
            self.helper.connector_logger.warning(
                "GreyNoise feed skipped rows that could not be imported",
                {"invalid": invalid},
            )
        if work_id is not None:
            message = "GreyNoise Feed connector imported " + str(imported) + " IPs"
            self.helper.api.work.to_processed(work_id, message)
        return imported, watermark

    @staticmethod
    def _callback_value(row: dict, column: str) -> str:
        return (row.get(column) or "").strip()

    @staticmethod
    def _is_flag_set(value: str) -> bool:
        return value.strip().lower() in ("1", "true")

    def _process_callback_labels(
        self, stage: str, trust_level: str, provider: str
    ) -> list:
        """Create the stage label, plus the trust and provider labels when present.

        The provider label follows the scanner feed rule: it is only added
        together with a trust level of 1, 2 or 3.
        """

        self.all_labels = []
        label_name, label_color = CALLBACK_STAGE_LABELS[stage]
        self._create_custom_label(label_name, label_color)
        trust_label = TRUST_LEVEL_LABELS.get(trust_level)
        if trust_label is not None:
            label_name, label_color = trust_label
            self._create_custom_label(label_name, label_color)
            if provider:
                self._create_custom_label(f"gn-provider: {provider}", label_color)
        return self.all_labels

    def _find_existing_patterns(self, patterns: list[str]) -> set[str]:
        """Return the patterns that already have an indicator in the platform.

        When the platform cannot be queried every pattern is reported as
        existing, so no score or description overwrites existing data.
        """

        existing = set()
        try:
            for start in range(0, len(patterns), PATTERN_LOOKUP_BATCH_SIZE):
                batch = patterns[start : start + PATTERN_LOOKUP_BATCH_SIZE]
                found = self.helper.api.indicator.list(
                    filters={
                        "mode": "and",
                        "filters": [
                            {
                                "key": "pattern",
                                "values": batch,
                                "operator": "eq",
                                "mode": "or",
                            }
                        ],
                        "filterGroups": [],
                    },
                    first=len(batch),
                    customAttributes="id pattern",
                )
                for indicator in found or []:
                    existing.add(indicator["pattern"])
        except Exception as err:
            self.helper.connector_logger.warning(
                "GreyNoise callback indicators could not be looked up, "
                "scores will not be set",
                {"error": str(err)},
            )
            return set(patterns)
        return existing

    def _convert_callback_row(self, row: dict, ip: str, is_new: bool) -> list:
        """Convert one callback row into an indicator, observable and relationship.

        Score and description are only set for an IP with no indicator yet, so a
        callback row never replaces the scanner feed's classification score.
        """

        is_stage2 = self._is_flag_set(self._callback_value(row, "is_stage2"))
        is_stage1 = self._is_flag_set(self._callback_value(row, "is_stage1"))
        if is_stage2:
            stage, stage_name = "stage2", "Stage 2 (C2 suspected)"
            score = self.config.greynoise_feed.indicator_score_malicious
        elif is_stage1:
            stage, stage_name = "stage1", "Stage 1 (file downloaded)"
            score = self.config.greynoise_feed.indicator_score_suspicious
        else:
            stage, stage_name = "unconfirmed", "Unconfirmed"
            score = self.config.greynoise_feed.indicator_score_suspicious

        labels = self._process_callback_labels(
            stage,
            self._callback_value(row, "trust_level"),
            self._callback_value(row, "bsi.name"),
        )
        first_seen = self._parse_timestamp(self._callback_value(row, "first_seen"))
        last_seen = self._parse_timestamp(self._callback_value(row, "last_seen"))
        created = first_seen or last_seen

        details = [
            "Callback stage: " + stage_name,
            "Scanners: " + (self._callback_value(row, "scanner_count") or "unknown"),
            "Files: " + (self._callback_value(row, "file_count") or "unknown"),
        ]
        country = self._callback_value(row, "country_code")
        if country:
            details.append("Country: " + country)
        description = "Callback IP detected by GreyNoise. " + ", ".join(details) + "."

        pattern = "[ipv4-addr:value = '" + ip + "']"
        external_reference = stix2.ExternalReference(
            source_name="GreyNoise Feed",
            url="https://viz.greynoise.io/ip/" + ip,
        )

        indicator_args = {
            "name": ip,
            "created_by_ref": self.identity["standard_id"],
            "pattern_type": "stix",
            "pattern": pattern,
            "external_references": [external_reference],
            "object_marking_refs": [stix2.TLP_GREEN],
            "labels": labels,
        }
        indicator_properties = {"x_opencti_main_observable_type": "IPv4-Addr"}
        observable_properties = {
            "created_by_ref": self.identity["standard_id"],
            "labels": labels,
            "external_references": [external_reference],
        }
        if created is not None:
            indicator_args["created"] = self._stix_timestamp(created)
        if is_new:
            indicator_args["description"] = description
            indicator_properties["x_opencti_score"] = score
            observable_properties["x_opencti_description"] = description
            observable_properties["x_opencti_score"] = score
        indicator_args["custom_properties"] = indicator_properties

        stix_indicator = stix2.Indicator(
            id=Indicator.generate_id(pattern), **indicator_args
        )
        stix_observable = stix2.IPv4Address(
            type="ipv4-addr",
            value=ip,
            object_marking_refs=[stix2.TLP_GREEN],
            custom_properties=observable_properties,
        )
        stix_relationship = stix2.Relationship(
            id=StixCoreRelationship.generate_id(
                "based-on", stix_indicator.id, stix_observable.id
            ),
            relationship_type="based-on",
            source_ref=stix_indicator.id,
            target_ref=stix_observable.id,
            created_by_ref=self.identity["standard_id"],
            object_marking_refs=[stix2.TLP_GREEN],
        )
        return [stix_indicator, stix_observable, stix_relationship]

    def _import_callback_csv(
        self, csv_path: Path, checkpoint: datetime
    ) -> tuple[int, datetime]:
        """Convert the callback CSV into STIX bundles.

        Rows with ``last_seen`` at or before ``checkpoint`` are skipped, like the
        scanner feed. Returns the imported count and the new watermark.
        """

        rows = []
        seen = set()
        invalid = 0
        skipped = 0
        watermark = checkpoint
        with csv_path.open(newline="", encoding="utf-8") as handle:
            reader = csv.DictReader(handle)
            columns = reader.fieldnames or []
            if "ip" not in columns:
                self.helper.connector_logger.error(
                    "GreyNoise callback CSV is missing required columns",
                    {"columns": columns},
                )
                raise ValueError("GreyNoise callback CSV is missing required columns")
            for row in reader:
                ip = (row.get("ip") or "").strip()
                if not ip:
                    continue
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    invalid += 1
                    self.helper.connector_logger.warning(
                        "GreyNoise callback row is not an IPv4 address "
                        "and will be skipped",
                        {"ip": ip},
                    )
                    continue
                last_seen = self._parse_timestamp(
                    self._callback_value(row, "last_seen")
                )
                if last_seen is None:
                    invalid += 1
                    self.helper.connector_logger.warning(
                        "GreyNoise callback row has no valid last_seen "
                        "and will be skipped",
                        {"ip": ip},
                    )
                    continue
                if last_seen <= checkpoint:
                    skipped += 1
                    continue
                if ip in seen:
                    continue
                seen.add(ip)
                rows.append((ip, row, last_seen))

        lookup = [
            "[ipv4-addr:value = '" + ip + "']"
            for ip, _, _ in rows
            if ip not in self.imported_ips
        ]
        existing = self._find_existing_patterns(lookup)

        imported = 0
        new = 0
        entities = []
        relationships = []
        work_id = None
        work_name = "GreyNoise Feed - Callback IP Import"
        for ip, row, last_seen in rows:
            is_new = (
                ip not in self.imported_ips
                and "[ipv4-addr:value = '" + ip + "']" not in existing
            )
            try:
                objects = self._convert_callback_row(row, ip, is_new)
            except Exception as err:
                invalid += 1
                self.helper.connector_logger.warning(
                    "GreyNoise callback row could not be converted",
                    {"ip": ip, "error": str(err)},
                )
                continue
            entities.extend(objects[:2])
            relationships.append(objects[2])
            imported += 1
            new += int(is_new)
            if last_seen > watermark:
                watermark = last_seen
            if len(entities) + len(relationships) >= BUNDLE_BATCH_SIZE:
                work_id = self._send_batch(
                    work_id, entities, relationships, work_name=work_name
                )
                entities = []
                relationships = []

        work_id = self._send_batch(
            work_id, entities, relationships, work_name=work_name
        )
        self.helper.connector_logger.info(
            "GreyNoise callback CSV processed",
            {
                "imported": imported,
                "scored_new": new,
                "skipped": skipped,
                "invalid": invalid,
            },
        )
        if work_id is not None:
            message = "GreyNoise Feed imported " + str(imported) + " callback IPs"
            self.helper.api.work.to_processed(work_id, message)
        return imported, watermark

    def _file_request_args(self, query: str) -> dict:
        return {
            "limit": self.config.greynoise_feed.limit,
            "format": FEED_FORMAT,
            "profile": FEED_PROFILE,
            "integration": INTEGRATION_NAME,
            "timeout": FILE_TIMEOUT,
        }

    def _wait_for_feed(self, session: GreyNoise, query: str) -> FileResult | None:
        """Poll file metadata until the pre-built CSV is ready."""

        request_args = self._file_request_args(query)
        for attempt in range(1, MAX_PROVISION_ATTEMPTS + 1):
            metadata = session.gnql_file_metadata(query, **request_args)
            self.helper.connector_logger.info(
                "GreyNoise feed file metadata",
                {
                    "status": metadata.status,
                    "profile": metadata.file_profile,
                    "row_count": metadata.row_count,
                    "total_count": metadata.total_count,
                    "truncated": metadata.truncated,
                    "generated_at": metadata.generated_at,
                    "feed_status": metadata.feed_status,
                    "attempt": attempt,
                },
            )
            if metadata.status == FileResult.STATUS_OK:
                if metadata.truncated:
                    self.helper.connector_logger.warning(
                        "GreyNoise feed file was truncated at the configured limit",
                        {
                            "row_count": metadata.row_count,
                            "total_count": metadata.total_count,
                            "limit": self.config.greynoise_feed.limit,
                        },
                    )
                return metadata
            if metadata.status != FileResult.STATUS_PROVISIONING:
                self.helper.connector_logger.error(
                    "GreyNoise feed file metadata returned an unexpected status",
                    {"status": metadata.status},
                )
                return None
            if attempt == MAX_PROVISION_ATTEMPTS:
                break
            wait_seconds = (
                DEFAULT_RETRY_AFTER_SECONDS
                if metadata.retry_after is None
                else metadata.retry_after
            )
            self.helper.connector_logger.info(
                "GreyNoise feed file is provisioning",
                {"retry_after": wait_seconds, "attempt": attempt},
            )
            time.sleep(wait_seconds)

        self.helper.connector_logger.warning(
            "GreyNoise feed file is still provisioning and will be retried next run",
            {"attempts": MAX_PROVISION_ATTEMPTS},
        )
        return None

    def _fetch_feed(self, session: GreyNoise, query: str) -> tuple[bool, Path | None]:
        """Download the pre-built CSV.

        Returns ``(completed, path)``. ``completed`` is false when state must
        not advance. ``path`` is set only when a file was written.
        """

        metadata = self._wait_for_feed(session, query)
        if metadata is None:
            return False, None
        if metadata.row_count == 0:
            self.helper.connector_logger.info(
                "GreyNoise feed file has no rows",
                {"query": query, "profile": FEED_PROFILE},
            )
            return True, None

        temp_file, temp_name = tempfile.mkstemp(prefix="greynoise-feed-", suffix=".csv")
        os.close(temp_file)
        csv_path = Path(temp_name)
        try:
            result = session.gnql_file(
                query, os.fspath(csv_path), **self._file_request_args(query)
            )
        except Exception:
            csv_path.unlink(missing_ok=True)
            raise
        if result.status != FileResult.STATUS_OK:
            csv_path.unlink(missing_ok=True)
            self.helper.connector_logger.warning(
                "GreyNoise feed file was not ready to download",
                {"status": result.status, "retry_after": result.retry_after},
            )
            return False, None
        self.helper.connector_logger.info(
            "Downloaded GreyNoise feed file",
            {
                "profile": result.file_profile or FEED_PROFILE,
                "row_count": result.row_count,
                "generated_at": result.generated_at,
            },
        )
        return True, csv_path

    def _process_callback_feed(
        self, session: GreyNoise, now: datetime, current_state
    ) -> None:
        """Download the callback IP file and import it when that feed is enabled.

        The query is ``last_seen:<callback_days>d`` against the callback source.
        Rows already imported are skipped with their own checkpoint, kept in the
        state next to the scanner feed's. A failure here does not change the
        scanner feed checkpoint, and the callback checkpoint only advances after
        a successful import.
        """

        days = self.config.greynoise_feed.callback_days
        checkpoint = self._load_checkpoint(
            current_state,
            now,
            key=CALLBACK_STATE_KEY,
            default_window=timedelta(days=days),
        )
        query = "last_seen:" + str(days) + "d"
        request_args = {
            "query": query,
            "format": FEED_FORMAT,
            "profile": CALLBACK_PROFILE,
            "integration": INTEGRATION_NAME,
            "timeout": FILE_TIMEOUT,
        }
        csv_path = None
        try:
            metadata = None
            for attempt in range(1, MAX_PROVISION_ATTEMPTS + 1):
                metadata = session.callback_file_metadata(**request_args)
                self.helper.connector_logger.info(
                    "GreyNoise callback file metadata",
                    {
                        "status": metadata.status,
                        "profile": metadata.file_profile,
                        "row_count": metadata.row_count,
                        "generated_at": metadata.generated_at,
                        "query": query,
                        "attempt": attempt,
                    },
                )
                if metadata.status == FileResult.STATUS_OK:
                    break
                if metadata.status != FileResult.STATUS_PROVISIONING:
                    self.helper.connector_logger.error(
                        "GreyNoise callback file metadata returned an unexpected status",
                        {"status": metadata.status},
                    )
                    return
                if attempt == MAX_PROVISION_ATTEMPTS:
                    self.helper.connector_logger.warning(
                        "GreyNoise callback file is still provisioning and will be retried next run",
                        {"attempts": MAX_PROVISION_ATTEMPTS},
                    )
                    return
                wait_seconds = (
                    DEFAULT_RETRY_AFTER_SECONDS
                    if metadata.retry_after is None
                    else metadata.retry_after
                )
                self.helper.connector_logger.info(
                    "GreyNoise callback file is provisioning",
                    {"retry_after": wait_seconds, "attempt": attempt},
                )
                time.sleep(wait_seconds)

            if metadata is None or metadata.row_count == 0:
                self.helper.connector_logger.info(
                    "GreyNoise callback file has no rows",
                    {"query": query},
                )
                return

            temp_file, temp_name = tempfile.mkstemp(
                prefix="greynoise-callback-", suffix=".csv"
            )
            os.close(temp_file)
            csv_path = Path(temp_name)
            result = session.callback_file(os.fspath(csv_path), **request_args)
            if result.status != FileResult.STATUS_OK:
                self.helper.connector_logger.warning(
                    "GreyNoise callback file was not ready to download",
                    {"status": result.status, "retry_after": result.retry_after},
                )
                return
            self.helper.connector_logger.info(
                "Downloaded GreyNoise callback file",
                {
                    "profile": result.file_profile,
                    "row_count": result.row_count,
                    "generated_at": result.generated_at,
                    "query": query,
                },
            )
            imported, watermark = self._import_callback_csv(csv_path, checkpoint)
            self._save_callback_state(watermark)
            self.helper.connector_logger.info(
                "GreyNoise callback import completed",
                {
                    "imported": imported,
                    CALLBACK_STATE_KEY: watermark.isoformat(),
                },
            )
        except RateLimitError as err:
            self.helper.connector_logger.error(
                "GreyNoise callback file request was rate limited",
                {"error": str(err)},
            )
        except RequestFailure as err:
            self.helper.connector_logger.error(
                "GreyNoise callback file request failed",
                {"error": str(err)},
            )
        except Exception:
            self.helper.connector_logger.exception(
                "GreyNoise callback file download failed"
            )
        finally:
            if csv_path is not None:
                csv_path.unlink(missing_ok=True)

    def _load_checkpoint(
        self,
        current_state,
        now: datetime,
        key: str = "most_recent_last_seen",
        default_window: timedelta = timedelta(days=30),
    ) -> datetime:
        if current_state is not None and key in current_state:
            parsed = self._parse_timestamp(current_state[key])
            if parsed is not None:
                return parsed
        return now - default_window

    def _merge_state(self, values: dict) -> None:
        """Save ``values`` without dropping the other keys of the stored state."""

        state = dict(self.helper.get_state() or {})
        state.update(values)
        self.helper.set_state(state)

    def _save_state(self, now: datetime, watermark: datetime, api_key_error: bool):
        self._merge_state(
            {
                "last_run_timestamp": now.astimezone(timezone.utc).isoformat(),
                "most_recent_last_seen": watermark.astimezone(timezone.utc).isoformat(),
                "api_key_error": api_key_error,
            }
        )

    def _save_callback_state(self, watermark: datetime) -> None:
        self._merge_state(
            {CALLBACK_STATE_KEY: watermark.astimezone(timezone.utc).isoformat()}
        )

    def process(self):
        self.helper.connector_logger.info("GreyNoise feed starting")

        self.labels_cache = {}
        self.imported_ips = set()
        try:
            now = datetime.now(timezone.utc)
            current_state = self.helper.get_state()
            if current_state is not None and current_state.get("api_key_error"):
                self.helper.connector_logger.error(
                    "API Key Error - Connector will not run - Update API Key and Clear State to Run Again"
                )
                return
            if current_state is not None and "last_run_timestamp" in current_state:
                last_run_timestamp = self._parse_timestamp(
                    current_state["last_run_timestamp"]
                )
            else:
                last_run_timestamp = None
            most_recent_last_seen = self._load_checkpoint(current_state, now)

            self.helper.connector_logger.info(
                "Fetching GreyNoise feed",
                {
                    "since": (
                        last_run_timestamp.isoformat()
                        if last_run_timestamp is not None
                        else None
                    ),
                    "most_recent_last_seen": most_recent_last_seen.isoformat(),
                },
            )

            session = None
            csv_path = None
            try:
                session = GreyNoise(
                    APIConfig(
                        api_key=self.config.greynoise_feed.api_key.get_secret_value(),
                        integration_name=INTEGRATION_NAME,
                    )
                )
                query = self.get_feed_query(
                    self.config.greynoise_feed.feed_type,
                    self.config.greynoise_feed.feed_scope,
                )
                self.helper.connector_logger.info(
                    "Requesting GreyNoise feed file",
                    {"query": query, "profile": FEED_PROFILE, "format": FEED_FORMAT},
                )
                completed, csv_path = self._fetch_feed(session, query)
                if completed:
                    if csv_path is None:
                        imported = 0
                        watermark = most_recent_last_seen
                    else:
                        imported, watermark = self._import_csv(
                            csv_path, most_recent_last_seen
                        )

                    self.helper.connector_logger.info(
                        "GreyNoise feed run completed",
                        {
                            "imported": imported,
                            "last_run_timestamp": now.astimezone(
                                timezone.utc
                            ).isoformat(),
                            "most_recent_last_seen": watermark.isoformat(),
                        },
                    )
                    self._save_state(now, watermark, api_key_error=False)
                if self.config.greynoise_feed.callback_enabled:
                    self._process_callback_feed(session, now, current_state)

            except RateLimitError as err:
                self.helper.connector_logger.error(
                    "GreyNoise API rate limit exceeded",
                    {"error": str(err)},
                )
            except RequestFailure as err:
                status_code = err.args[0] if err.args else None
                if status_code == 401:
                    self._save_state(now, most_recent_last_seen, api_key_error=True)
                    self.helper.connector_logger.error(
                        "API authentication failed - your plan may not support this endpoint"
                    )
                else:
                    self.helper.connector_logger.error(
                        "GreyNoise feed request failed",
                        {"error": str(err)},
                    )
            except Exception:
                self.helper.connector_logger.exception("GreyNoise feed run failed")
            finally:
                if csv_path is not None:
                    csv_path.unlink(missing_ok=True)
                if session is not None:
                    try:
                        session.close()
                    except Exception:
                        self.helper.connector_logger.exception(
                            "GreyNoise API client could not be closed"
                        )

        except (KeyboardInterrupt, SystemExit):
            self.helper.connector_logger.info("Connector stop")
            sys.exit(0)
        except Exception as err:
            self.helper.connector_logger.error(
                "GreyNoise feed stopped",
                {"error": str(err)},
            )
            sys.exit(1)

    def run(self):
        self.helper.schedule_process(
            message_callback=self.process,
            duration_period=self.config.connector.duration_period.total_seconds(),
        )
