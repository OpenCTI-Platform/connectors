"""RST Threat Feed external-import connector."""

import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

import requests
from connector.converter_to_stix import ConverterToStix
from connector.feed_converter import FeedType, feed_converter
from connector.settings import ConnectorSettings
from pycti import OpenCTIConnectorHelper
from rst_threat_feed_client import MitreTtpDownloader, ThreatFeedClient

_OPENCTI_RETRY_MIN_DELAY_S = 1
_MAX_BUNDLE_OBJECTS = 5000


class RSTThreatFeed:
    def __init__(
        self, *, config: ConnectorSettings, helper: OpenCTIConnectorHelper
    ) -> None:
        self.config = config
        self.helper = helper

        feed = self.config.rst_threat_feed
        self._downloader_config = {
            "baseurl": str(feed.baseurl).rstrip("/"),
            "apikey": feed.apikey.get_secret_value(),
            "contimeout": int(feed.contimeout),
            "readtimeout": int(feed.readtimeout),
            "retry": int(feed.retry),
            "ssl_verify": bool(feed.ssl_verify),
            "proxy": feed.proxy or "",
            "latest": str(feed.latest),
        }
        self._feed_flags = {
            FeedType.IP: bool(feed.ip),
            FeedType.DOMAIN: bool(feed.domain),
            FeedType.URL: bool(feed.url),
            FeedType.HASH: bool(feed.hash),
        }
        self._min_score_import = int(feed.min_score_import)
        self._min_score_detection = {
            "IPv4-Addr": int(feed.min_score_detection_ip),
            "Network-Traffic": int(feed.min_score_detection_ip),
            "Domain-Name": int(feed.min_score_detection_domain),
            "Url": int(feed.min_score_detection_url),
            "StixFile": int(feed.min_score_detection_hash),
        }
        self._only_new = bool(feed.only_new)
        self._only_attributed = bool(feed.only_attributed)
        self._keep_named_vulns = bool(feed.keep_named_vulns)
        self._create_custom_ttps = bool(feed.create_custom_ttps)
        self._create_mitre_ttps = bool(feed.create_mitre_ttps)
        self._create_network_traffic_patterns = feed.create_network_traffic_patterns
        self._max_retries = int(feed.max_retries)
        self._retry_delay = int(feed.retry_delay)
        self._retry_backoff_multiplier = float(feed.retry_backoff_multiplier)

        self.mitre_downloader = MitreTtpDownloader()
        self.mitre_ttp_mapping = self.mitre_downloader.load_ttp_mapping()
        self.converter = ConverterToStix(
            helper=self.helper,
            min_score_detection=self._min_score_detection,
            create_custom_ttps=self._create_custom_ttps,
            create_mitre_ttps=self._create_mitre_ttps,
        )

    def feed_enabled(self, ioc_type: str) -> bool:
        if ioc_type not in self._feed_flags:
            raise ValueError(
                f"Only {list(self._feed_flags)} values supported, got {ioc_type}"
            )
        return self._feed_flags[ioc_type]

    def _publish_connector_info(self, *, mark_last_run: bool) -> None:
        helper = self.helper
        try:
            duration_period_s = self.config.connector.duration_period.total_seconds()
            try:
                helper.check_connector_buffering()
            except Exception:
                helper.connector_info.queue_threshold = float(
                    helper.connect_queue_threshold
                )
            if mark_last_run:
                helper.last_run_datetime()
            helper.next_run_datetime(duration_period_s)
            helper.force_ping()
        except Exception as exc:
            helper.connector_logger.warning(
                f"Failed to publish connector status to OpenCTI UI: {exc}"
            )

    def process_message(self) -> None:
        timestamp = int(time.time())
        self._publish_connector_info(mark_last_run=False)

        try:
            self.mitre_downloader.download_mitre_ttps()
            self.mitre_ttp_mapping = self.mitre_downloader.load_ttp_mapping()
        except Exception as exc:
            self.helper.connector_logger.error(
                f"Failed to update MITRE TTP mappings: {exc}"
            )

        all_feeds_succeeded = True
        for ioc_feed_type in (
            FeedType.IP,
            FeedType.DOMAIN,
            FeedType.URL,
            FeedType.HASH,
        ):
            if self.feed_enabled(ioc_feed_type):
                if not self._process_feed(ioc_feed_type, timestamp):
                    all_feeds_succeeded = False

        if all_feeds_succeeded:
            current_state = self.helper.get_state() or {}
            current_state["last_run"] = timestamp
            self.helper.set_state(current_state)
            self._publish_connector_info(mark_last_run=True)
        else:
            self.helper.connector_logger.warning(
                "One or more feeds failed; skipping last_run state update."
            )
            self._publish_connector_info(mark_last_run=False)

        if self.helper.connect_run_and_terminate:
            self.helper.connector_logger.info("Connector stopped")
            self.helper.force_ping()
            sys.exit(0)

    def run(self) -> None:
        self.helper.connector_logger.info("Starting RST Threat Feed connector")
        self.helper.connector_logger.info(
            f"OpenCTI import: bounded bundles (max {_MAX_BUNDLE_OBJECTS} objects per bundle)"
        )
        enabled = [name for name, on in self._feed_flags.items() if on]
        self.helper.connector_logger.info(f"Enabled feeds: {enabled}")
        self.helper.connector_logger.info(
            "Network-traffic patterns: " f"{self._create_network_traffic_patterns}"
        )

        duration_period_s = self.config.connector.duration_period.total_seconds()
        self.helper.connector_logger.info(
            f"Scheduled execution period: {duration_period_s}s"
        )
        self.helper.schedule_process(
            message_callback=self.process_message,
            duration_period=duration_period_s,
        )

    def _process_feed(self, feed_type: str, timestamp: int) -> bool:
        file_path: Optional[str] = None
        try:
            client = ThreatFeedClient(self._downloader_config)
            result = client.get_feed(feed_type)
            if result.get("status") != "ok":
                self.helper.connector_logger.error(
                    f"Failed to download {feed_type} feed: {result}"
                )
                return False

            file_path = result["message"]
            stix_objects = self._create_stix_objects(file_path, feed_type)
            if not stix_objects:
                self.helper.connector_logger.info(
                    f"[{feed_type}] no STIX objects to send"
                )
                return True
            return bool(self._batch_send(stix_objects, timestamp, feed_type))
        except Exception as exc:
            self.helper.connector_logger.error(
                f"Error processing {feed_type} feed. Error: {exc}"
            )
            return False
        finally:
            if file_path and os.path.exists(file_path):
                try:
                    os.remove(file_path)
                except OSError as exc:
                    self.helper.connector_logger.warning(
                        f"Failed to remove temp feed file {file_path}: {exc}"
                    )

    def _create_stix_objects(self, filepath: str, feed_type: str) -> List[Any]:
        self.helper.connector_logger.info(f"Parsing IOCs from {filepath}")
        iocs, threats, mapping = feed_converter(
            filepath,
            feed_type,
            self._min_score_import,
            self._only_new,
            self._only_attributed,
            self._keep_named_vulns,
            self._create_mitre_ttps,
            self._create_custom_ttps,
            self.mitre_ttp_mapping,
            self._create_network_traffic_patterns,
        )
        self.helper.connector_logger.info(
            f"Parsed IOCs: {len(iocs)}, Threats: {len(threats)}, "
            f"Mappings: {len(mapping)}"
        )
        return self.converter.create_stix_objects(iocs, threats, mapping)

    def _batch_send(
        self, stix_objects: List[Any], timestamp: int, feed_type: str
    ) -> bool:
        if not stix_objects:
            return True

        bundles = self._split_into_bundles(stix_objects)
        total_batches = len(bundles)
        self.helper.connector_logger.info(
            f"[{feed_type}] OpenCTI push ({len(stix_objects)} object(s) in "
            f"{total_batches} bundle(s))"
        )
        for idx, bundle in enumerate(bundles, start=1):
            ok = (
                self._batch_send_one(bundle, timestamp, feed_type)
                if total_batches == 1
                else self._batch_send_one(
                    bundle,
                    timestamp,
                    feed_type,
                    batch_index=idx,
                    total_batches=total_batches,
                )
            )
            if not ok:
                return False
        return True

    @classmethod
    def _split_into_bundles(
        cls,
        stix_objects: List[Any],
        max_bundle_objects: Optional[int] = None,
    ) -> List[List[Any]]:
        """
        Split STIX objects into bounded, self-contained bundles.

        Every bundle repeats the author and marking-definition preamble,
        keeps each relationship together with its source and target endpoints,
        and preserves dependency-safe ordering.
        """
        limit = (
            _MAX_BUNDLE_OBJECTS
            if max_bundle_objects is None
            else int(max_bundle_objects)
        )
        ordered = cls._order_stix_objects(stix_objects)
        if not ordered:
            return []
        if len(ordered) <= limit:
            return [ordered]

        preamble: List[Any] = []
        preamble_ids: Set[str] = set()
        entities_list: List[Tuple[Optional[str], Any]] = []
        entities_by_id: Dict[str, Any] = {}
        relationships: List[Any] = []
        notes: List[Any] = []

        for obj in ordered:
            obj_type, oid = cls._stix_type_and_id(obj)
            if (
                obj_type == "identity"
                and getattr(obj, "identity_class", None) == "organization"
            ):
                preamble.append(obj)
                if oid:
                    preamble_ids.add(oid)
            elif obj_type == "marking-definition":
                preamble.append(obj)
                if oid:
                    preamble_ids.add(oid)
            elif obj_type == "relationship":
                relationships.append(obj)
            elif obj_type == "note":
                notes.append(obj)
            else:
                entities_list.append((oid, obj))
                if oid:
                    entities_by_id[oid] = obj

        effective_max = max(len(preamble) + 3, limit)

        rels_by_source: Dict[str, List[Tuple[Any, Optional[str]]]] = {}
        orphan_rels: List[Tuple[Any, Optional[str]]] = []
        for rel in relationships:
            source_ref, target_ref = cls._relationship_refs(rel)
            if source_ref and source_ref in entities_by_id:
                rels_by_source.setdefault(source_ref, []).append((rel, target_ref))
            else:
                orphan_rels.append((rel, target_ref))

        notes_by_ref: Dict[str, List[Any]] = {}
        orphan_notes: List[Any] = []
        for note in notes:
            refs = cls._note_object_refs(note)
            primary_ref = next((r for r in refs if r in entities_by_id), None)
            if primary_ref:
                notes_by_ref.setdefault(primary_ref, []).append(note)
            else:
                orphan_notes.append(note)

        bundles: List[List[Any]] = []
        chunk_objects: List[Any] = []
        chunk_ids: Set[str] = set(preamble_ids)

        def flush() -> None:
            nonlocal chunk_objects, chunk_ids
            if not chunk_objects:
                return
            bundles.append(cls._order_stix_objects(preamble + chunk_objects))
            chunk_objects = []
            chunk_ids = set(preamble_ids)

        def collect_new(group: List[Any]) -> List[Tuple[Optional[str], Any]]:
            result: List[Tuple[Optional[str], Any]] = []
            local_ids: Set[str] = set()
            for item in group:
                _, item_id = cls._stix_type_and_id(item)
                if item_id:
                    if item_id in chunk_ids or item_id in local_ids:
                        continue
                    local_ids.add(item_id)
                result.append((item_id, item))
            return result

        def add_group(group: List[Any]) -> None:
            new_items = collect_new(group)
            if not new_items:
                return
            if (
                chunk_objects
                and len(preamble) + len(chunk_objects) + len(new_items) > effective_max
            ):
                flush()
                new_items = collect_new(group)
            for item_id, item in new_items:
                chunk_objects.append(item)
                if item_id:
                    chunk_ids.add(item_id)

        emitted_entity_ids: Set[str] = set()

        for oid, entity in entities_list:
            if not oid or oid not in rels_by_source:
                continue
            emitted_entity_ids.add(oid)
            for rel, target_ref in rels_by_source[oid]:
                unit: List[Any] = [entity]
                if target_ref and target_ref in entities_by_id:
                    unit.append(entities_by_id[target_ref])
                    emitted_entity_ids.add(target_ref)
                unit.append(rel)
                add_group(unit)
            for note in notes_by_ref.pop(oid, []):
                add_group([entity, note])

        for oid, entity in entities_list:
            if oid and oid in emitted_entity_ids:
                continue
            attached_notes = notes_by_ref.pop(oid, []) if oid else []
            if attached_notes:
                for note in attached_notes:
                    add_group([entity, note])
            else:
                add_group([entity])
            if oid:
                emitted_entity_ids.add(oid)

        for ref_id, remaining_notes in notes_by_ref.items():
            ref_obj = entities_by_id.get(ref_id)
            for note in remaining_notes:
                add_group([ref_obj, note] if ref_obj is not None else [note])

        for note in orphan_notes:
            add_group([note])

        for rel, target_ref in orphan_rels:
            unit = []
            if target_ref and target_ref in entities_by_id:
                unit.append(entities_by_id[target_ref])
            unit.append(rel)
            add_group(unit)

        flush()
        return bundles

    @classmethod
    def _order_stix_objects(cls, stix_objects: List[Any]) -> List[Any]:
        """
        Dependency-safe order for OpenCTI ingestion:

        author identities → markings → sector identities → entities → notes → relationships
        """
        authors: List[Any] = []
        markings: List[Any] = []
        other_identities: List[Any] = []
        entities: List[Any] = []
        notes: List[Any] = []
        relationships: List[Any] = []
        seen: Dict[str, bool] = {}

        for obj in stix_objects:
            obj_type, oid = cls._stix_type_and_id(obj)
            if oid and oid in seen:
                continue
            if oid:
                seen[oid] = True

            if obj_type == "identity":
                identity_class = getattr(obj, "identity_class", None)
                if identity_class == "organization":
                    authors.append(obj)
                else:
                    other_identities.append(obj)
            elif obj_type == "marking-definition":
                markings.append(obj)
            elif obj_type == "note":
                notes.append(obj)
            elif obj_type == "relationship":
                relationships.append(obj)
            else:
                entities.append(obj)

        return authors + markings + other_identities + entities + notes + relationships

    def _sleep_before_retry(self, delay_s: int) -> int:
        sleep_s = max(_OPENCTI_RETRY_MIN_DELAY_S, int(delay_s))
        self.helper.connector_logger.info(f"Retrying in {sleep_s} seconds...")
        time.sleep(sleep_s)
        next_delay = int(sleep_s * self._retry_backoff_multiplier) or sleep_s
        return max(_OPENCTI_RETRY_MIN_DELAY_S, next_delay)

    @staticmethod
    def _is_retryable_upload_error(exc: BaseException) -> bool:
        return isinstance(
            exc,
            (
                ConnectionError,
                OSError,
                TimeoutError,
                requests.exceptions.RequestException,
            ),
        )

    def _mark_work_failed(
        self, work_id: Optional[str], feed_type: str, exc: BaseException
    ) -> None:
        if not work_id:
            return
        try:
            self.helper.api.work.to_processed(
                work_id,
                f"[{feed_type}] upload failed: {exc}",
                in_error=True,
            )
        except Exception as close_ex:
            self.helper.connector_logger.warning(
                f"[{feed_type}] failed to mark work {work_id} in_error: {close_ex}"
            )

    def _complete_work(self, work_id: str, feed_type: str, message: str) -> None:
        max_retries = max(1, int(self._max_retries))
        retry_delay = self._retry_delay
        for attempt in range(max_retries):
            try:
                self.helper.api.work.to_processed(work_id, message)
                return
            except Exception as exc:
                if self._is_retryable_upload_error(exc) and attempt < max_retries - 1:
                    self.helper.connector_logger.warning(
                        f"[{feed_type}] work completion attempt "
                        f"{attempt + 1}/{max_retries} failed for {work_id}: {exc}"
                    )
                    retry_delay = self._sleep_before_retry(retry_delay)
                    continue
                self.helper.connector_logger.warning(
                    f"[{feed_type}] bundle uploaded but failed to mark work "
                    f"{work_id} as processed: {exc}"
                )
                return

    def _batch_send_one(
        self,
        stix_objects: List[Any],
        timestamp: int,
        feed_type: str,
        *,
        batch_index: Optional[int] = None,
        total_batches: Optional[int] = None,
    ) -> bool:
        now = datetime.fromtimestamp(timestamp, tz=timezone.utc)
        batch_suffix = (
            f" ({batch_index}/{total_batches})"
            if batch_index is not None and total_batches and total_batches > 1
            else ""
        )
        friendly_name = (
            f"RST Threat Feed [{feed_type}]{batch_suffix} @ "
            f"{now.strftime('%Y-%m-%d %H:%M:%S')}"
        )
        self.helper.connector_logger.debug(
            f"[{feed_type}]{batch_suffix} start uploading {len(stix_objects)} object(s)"
        )

        max_retries = max(1, int(self._max_retries))
        retry_delay = self._retry_delay
        uploaded_work_id: Optional[str] = None

        for attempt in range(max_retries):
            work_id: Optional[str] = None
            try:
                work_id = self.helper.api.work.initiate_work(
                    self.helper.connect_id, friendly_name
                )
                self.helper.send_stix2_bundle(
                    self.helper.stix2_create_bundle(stix_objects),
                    work_id=work_id,
                    cleanup_inconsistent_bundle=True,
                )
                uploaded_work_id = work_id
                break

            except Exception as exc:
                self._mark_work_failed(work_id, feed_type, exc)
                if self._is_retryable_upload_error(exc):
                    self.helper.connector_logger.error(
                        f"[{feed_type}] push attempt {attempt + 1}/{max_retries} "
                        f"failed: {exc}"
                    )
                    if attempt < max_retries - 1:
                        retry_delay = self._sleep_before_retry(retry_delay)
                        continue
                    self.helper.connector_logger.error(
                        f"[{feed_type}] failed to upload bundle after "
                        f"{max_retries} attempts."
                    )
                    return False

                self.helper.connector_logger.error(
                    f"[{feed_type}] unexpected error during upload: {exc}"
                )
                raise

        if uploaded_work_id is None:
            return False

        self.helper.connector_logger.info(
            f"[{feed_type}]{batch_suffix} sent bundle of "
            f"{len(stix_objects)} object(s)"
        )
        self._complete_work(
            uploaded_work_id,
            feed_type,
            f"Sent bundle of {len(stix_objects)} object(s) for "
            f"{feed_type}{batch_suffix}",
        )
        return True

    @staticmethod
    def _note_object_refs(obj: Any) -> List[str]:
        refs = getattr(obj, "object_refs", None)
        if isinstance(refs, (list, tuple)):
            return [str(r) for r in refs if r]
        try:
            payload = json.loads(obj.serialize())
        except Exception:
            return []
        if not isinstance(payload, dict):
            return []
        raw_refs = payload.get("object_refs")
        if isinstance(raw_refs, list):
            return [str(r) for r in raw_refs if r]
        return []

    @staticmethod
    def _relationship_refs(obj: Any) -> Tuple[Optional[str], Optional[str]]:
        source_ref = getattr(obj, "source_ref", None)
        target_ref = getattr(obj, "target_ref", None)
        if isinstance(source_ref, str) or isinstance(target_ref, str):
            return (
                str(source_ref) if isinstance(source_ref, str) and source_ref else None,
                str(target_ref) if isinstance(target_ref, str) and target_ref else None,
            )
        try:
            payload = json.loads(obj.serialize())
        except Exception:
            return None, None
        if not isinstance(payload, dict):
            return None, None
        src = payload.get("source_ref")
        tgt = payload.get("target_ref")
        return (str(src) if src else None, str(tgt) if tgt else None)

    @staticmethod
    def _stix_type_and_id(obj: Any) -> Tuple[Optional[str], Optional[str]]:
        obj_type = getattr(obj, "type", None)
        obj_id = getattr(obj, "id", None)
        if isinstance(obj_type, str) and obj_type:
            return obj_type, str(obj_id) if obj_id else None
        try:
            payload = json.loads(obj.serialize())
        except Exception:
            return None, None
        if not isinstance(payload, dict):
            return None, None
        oid = payload.get("id")
        return payload.get("type"), str(oid) if oid else None
