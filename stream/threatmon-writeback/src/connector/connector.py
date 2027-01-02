"""STREAM connector: OpenCTI workflow status changes -> ThreatMon alarm status."""

from __future__ import annotations

import json
import time
from typing import Any

from connector.mapping import (
    ENTITY_TYPES,
    alarm_code,
    bound_to_alarm,
    build_remarks,
    changed_workflow_name,
    creator_ids,
    entity_type,
    made_by,
    normalize_workflow_name,
)
from connector.settings import ConnectorSettings
from connector.writeback_queue import StatusJob, WritebackQueue
from pycti import OpenCTIConnectorHelper
from threatmon_client import ThreatMonStatusClient


class ThreatMonWritebackConnector:
    """Write the triage of ThreatMon Incidents and Cases back to ThreatMon.

    Only entities created by the ThreatMon import connector's user are
    considered: they carry the alarm code in a "ThreatMon" external reference.
    When an analyst moves one to a mapped workflow status, the alarm gets the
    mapped ThreatMon status, with a remark naming the OpenCTI status.
    """

    def __init__(self, config: ConnectorSettings, helper: OpenCTIConnectorHelper):
        self.config = config
        self.helper = helper
        cfg = config.threatmon_writeback
        self.import_user_ids = cfg.import_user_id_set
        self.status_map = cfg.status_map
        scope = {str(s).strip().lower() for s in config.connector.scope or []}
        self.entity_types = ENTITY_TYPES & scope
        self.client = ThreatMonStatusClient(
            base_url=str(cfg.api_url),
            api_key=cfg.api_key.get_secret_value(),
            customer_name=cfg.customer_name,
        )
        self.queue = WritebackQueue(
            self.client, self.helper.connector_logger, self._report_error
        )
        if cfg.api_url.scheme != "https":
            self.helper.connector_logger.warning(
                "THREATMON_WRITEBACK_API_URL is not https: the API key is sent "
                "unencrypted"
            )

    def check_stream_id(self) -> None:
        """Raise when the live stream ID is missing."""
        stream_id = self.helper.connect_live_stream_id
        if not stream_id or stream_id == "ChangeMe":
            raise ValueError(
                "Missing live stream ID: set CONNECTOR_LIVE_STREAM_ID "
                "(Data sharing > Live streams)."
            )

    def run(self) -> None:
        """Listen to the live stream until the connector stops."""
        self.check_stream_id()
        self.queue.start()
        # listen_stream starts the stream thread and returns at once: the
        # worker must keep running after it (it is a daemon thread).
        self.helper.listen_stream(
            message_callback=self.process_message,
            start_timestamp=self.first_start_timestamp(),
        )

    def first_start_timestamp(self) -> str | None:
        """Where a first start begins reading the stream: now.

        Without a saved position pycti reads the stream from its very first
        event, so changes analysts made long ago (before this connector was
        deployed) would be sent to ThreatMon and could overwrite newer alarm
        statuses. CONNECTOR_LIVE_STREAM_START_TIMESTAMP still wins when set.
        """
        if self.helper.connect_live_stream_start_timestamp is not None:
            return None
        if self.helper.get_state() is not None:
            return None
        self.helper.connector_logger.info(
            "First start: writing back changes made from now on"
        )
        return str(int(time.time() * 1000))

    def process_message(self, msg: Any) -> None:
        """Handle one stream event. Never raises for a single event.

        An exception would stop the listener before it saves its position,
        and the event would be replayed again and again.
        """
        try:
            self._process(msg)
        except Exception as err:  # noqa: BLE001 (see the docstring)
            self.helper.connector_logger.error(
                "ThreatMon write-back failed, skipping this change",
                meta={"error": str(err), "error_type": type(err).__name__},
            )

    def _process(self, msg: Any) -> None:
        if getattr(msg, "event", None) != "update":
            return
        payload = self._payload(msg)
        entity = payload.get("data")
        if not isinstance(entity, dict) or entity_type(entity) not in self.entity_types:
            return
        workflow_name = changed_workflow_name(payload)
        if workflow_name is None:
            return
        meta: dict[str, Any] = {"id": entity.get("id"), "workflow": workflow_name}
        log = self.helper.connector_logger

        if made_by(payload) & self.import_user_ids:
            log.debug("Skipping a change made by the import connector", meta=meta)
            return
        # External references and labels can be edited by any user with write
        # access; the platform-set creator proves the import connector made it.
        if not creator_ids(entity) & self.import_user_ids:
            log.debug("Skipping, not created by the ThreatMon import", meta=meta)
            return
        code = alarm_code(entity)
        if code is None:
            log.debug("Skipping, no ThreatMon alarm code", meta=meta)
            return
        meta["alarm_code"] = code
        if not bound_to_alarm(entity, code):
            log.warning(
                "Skipping, the ThreatMon reference does not match the alarm "
                "this entity was imported for",
                meta=meta,
            )
            return
        status = self.status_map.get(normalize_workflow_name(workflow_name))
        if status is None:
            log.info(
                "Workflow status is not mapped to a ThreatMon status, not written back",
                meta=meta,
            )
            self.queue.cancel(code, meta)
            return
        meta["status"] = status
        self.queue.submit(
            StatusJob(
                code=code,
                status=status,
                remarks=build_remarks(entity, workflow_name, status),
                meta=meta,
            )
        )

    def _report_error(self, code: str, message: str, criticity: int) -> None:
        """Show an error on the connector page in OpenCTI (thread-safe)."""
        self.helper.connector_info.add_error(code, message, criticity)

    @staticmethod
    def _payload(msg: Any) -> dict[str, Any]:
        raw = getattr(msg, "data", None)
        try:
            payload = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        except ValueError:
            return {}
        return payload if isinstance(payload, dict) else {}
