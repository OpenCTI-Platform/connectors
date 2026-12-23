"""OpenCTI side of the connector: the callback, its guards and the bundle."""

import json

from connector.converter_to_stix import build_bundle
from connector.enrichment import Enrichment, enrich
from connector.exceptions import (
    StixMappingError,
    WhisperClientError,
    WhisperTlpError,
)
from connector.lookups import LookupRun
from connector.queries import supported_entity_types
from connector.result_parser import parse_asn
from connector.settings import ConnectorSettings
from connector.whisper_client import WhisperClient
from connectors_sdk import InternalEnrichmentConnector
from pycti import OpenCTIConnectorHelper


class WhisperConnector:
    """OpenCTI internal-enrichment connector for the Whisper graph.

    For each enrichment request, resolves the observable, runs the matching
    Cypher template against Whisper, translates the result into a STIX 2.1
    bundle, and sends it to OpenCTI for ingestion.
    """

    def __init__(
        self,
        helper: OpenCTIConnectorHelper,
        config: ConnectorSettings,
        client: WhisperClient | None = None,
    ) -> None:
        """Construct the connector with externally-built helper and settings.

        ``main.py`` builds both the helper and the ``ConnectorSettings`` from
        the connectors-sdk; the connector consumes the typed ``whisper:`` block
        (``api_url``, ``api_key``) and ``connector.max_tlp``. ``client`` is injectable for
        tests; production passes a freshly-built ``WhisperClient``.
        """
        self.helper = helper
        self.config = config
        self.client = client or WhisperClient(
            api_url=config.whisper.api_url,
            api_key=config.whisper.api_key.get_secret_value(),
        )

    def _is_entity_in_scope(self, entity_type: str) -> bool:
        """Whether ``entity_type`` has a Whisper Cypher template.

        Mirrors the ``QUERIES`` keyset; we don't read ``helper.connect_scope``
        because the scope env var may legitimately be a superset (the
        operator might enable the connector for ``Url`` even though we
        return ``not supported``, just to discover supported types).
        """
        return entity_type in supported_entity_types()

    def _extract_and_check_markings(self, observable: dict) -> None:
        """Refuse to enrich if the observable's TLP marking exceeds
        ``connector.max_tlp``. Pulled from the shodan-internetdb pattern.

        The connector's Whisper API key effectively grants access to
        whatever the OpenCTI user it impersonates can see; enriching past
        the TLP ceiling would leak intel to a less-trusted Whisper
        account. Raises ``WhisperTlpError`` on violation.
        """
        max_tlp = self.config.connector.max_tlp
        for marking in observable.get("objectMarking", []) or []:
            if marking.get("definition_type") != "TLP":
                continue
            # One TLP at a time, so that the message names the TLP refused
            if not InternalEnrichmentConnector.is_entity_tlp_allowed(
                [marking["definition"]], max_tlp
            ):
                raise WhisperTlpError(
                    f"observable TLP marking {marking['definition']!r} "
                    f"exceeds connector.max_tlp={max_tlp}"
                )

    def _send_passthrough_bundle(self, stix_objects: list) -> str:
        """Re-ship the worker-supplied bundle unchanged.

        Used in two cases under v7 ``playbook_compatible=True``:
        1. Out-of-scope entity arriving via a playbook chain (no
           ``event_type``) — downstream playbook nodes would lose data
           if we returned an empty bundle.
        2. Defensive default for any unanticipated playbook routing.
        """
        if not stix_objects:
            return "playbook pass-through: no stix_objects to forward"
        bundle = self.helper.stix2_create_bundle(stix_objects)
        self.helper.send_stix2_bundle(bundle, cleanup_inconsistent_bundle=True)
        return f"playbook pass-through: forwarded {len(stix_objects)} STIX object(s)"

    def _process_message(self, data: dict) -> str:
        """v7 internal-enrichment callback.

        The data dict carries everything we need — pycti 7.x hands us
        the enrichment entity, its STIX form, and the bundle's stix
        objects directly, removing the need for a separate
        ``helper.api.stix_cyber_observable.read()`` round-trip.

        Flow:
        1. TLP check → refuse if observable marking exceeds max_tlp.
        2. Scope check → for unsupported types, either return a clear
           status (real-time event) or pass through the original bundle
           (playbook chain).
        3. Delegate to ``_enrich_observable`` for the real enrichment.
        """
        observable = data.get("enrichment_entity") or {}
        # Bracket access required by the upstream Verified linter (VC322/VC319);
        # `or []` preserves the missing-key/None semantics of .get().
        stix_objects = (data["stix_objects"] if "stix_objects" in data else None) or []
        if not observable:
            return "missing enrichment_entity in v7 callback payload"

        try:
            self._extract_and_check_markings(observable)
        except WhisperTlpError as exc:
            self.helper.connector_logger.warning(
                "Refusing to enrich — TLP exceeds connector.max_tlp",
                {"entity_id": observable.get("id"), "error": str(exc)},
            )
            return self._nothing_added(str(exc), data, stix_objects)

        entity_type = observable.get("entity_type") or ""
        if not self._is_entity_in_scope(entity_type):
            if data.get("event_type"):
                # Real-time enrichment request: tell the analyst the type
                # isn't supported, don't ship a bundle.
                return (
                    f"entity type {entity_type!r} not supported by Whisper enrichment"
                )
            # Playbook chain: forward the original bundle so downstream
            # nodes see the entity untouched. This is the v7
            # playbook_compatible=True contract.
            return self._send_passthrough_bundle(stix_objects)

        try:
            sent, status = self._enrich_observable(observable, stix_objects)
        except (WhisperClientError, StixMappingError):
            # A spent quota, a rejected key, an outage or an unmappable answer,
            # all raised before any bundle went out. The work still ends in
            # error, but a playbook stalls unless it gets its bundle back. A
            # failed send raises neither, so it is never sent a second time.
            if not data.get("event_type"):
                self._send_passthrough_bundle(stix_objects)
            raise
        return status if sent else self._nothing_added(status, data, stix_objects)

    def _nothing_added(self, status: str, data: dict, stix_objects: list) -> str:
        """End without Whisper data. A playbook still needs its bundle back."""
        if not data.get("event_type"):
            self._send_passthrough_bundle(stix_objects)
        return status

    def run(self) -> None:
        """Block on the OpenCTI queue, dispatching ``_process_message``
        for each enrichment request. Called from ``main.py`` after the
        helper has been built.
        """
        self.helper.listen(message_callback=self._process_message)

    def _enrich_observable(
        self, observable: dict, stix_objects: list
    ) -> tuple[bool, str]:
        """Enrich and send. Returns whether a bundle went out, and the status."""
        entity_type = observable.get("entity_type")
        value = observable.get("observable_value") or observable.get("value")

        # OpenCTI shows an AS by its name; the graph knows it by its number.
        if entity_type == "Autonomous-System":
            number = observable.get("number")
            if number is not None:
                value = f"AS{number}"
            elif parse_asn(value) is None:
                return (
                    False,
                    f"observable {observable.get('id')!r} has no AS number to enrich",
                )

        if not value:
            return False, f"observable {observable.get('id')!r} has no value to enrich"

        context = {
            "entity_id": observable.get("id"),
            "entity_type": entity_type,
            "value": value,
        }
        self.helper.connector_logger.info("Enriching via Whisper", context)
        run = LookupRun(self.client, self.helper.connector_logger, context)
        run.start()
        result = enrich(
            run, entity_type, value, self.config.whisper.indicator_min_level
        )
        run.finish()
        if result.is_empty:
            self.helper.connector_logger.info("No Whisper data for entity", context)
            return False, f"No Whisper data for {value}{run.status_suffix()}"
        return True, self._ship(result, run, value, context, stix_objects)

    def _ship(
        self,
        result: Enrichment,
        run: LookupRun,
        value: str,
        context: dict,
        stix_objects: list,
    ) -> str:
        """Send the bundle and return the status line OpenCTI shows."""

        try:
            bundle = build_bundle(
                list(result.nodes.values()) or [result.seed],
                result.edges,
                extra_objects=result.extra_objects,
            )
        except StixMappingError as exc:
            self.helper.connector_logger.error(
                "STIX mapping failed", {**context, "error": str(exc)}
            )
            raise

        self.helper.send_stix2_bundle(
            self.helper.stix2_create_bundle(_merge(stix_objects, bundle.objects)),
            cleanup_inconsistent_bundle=True,
        )
        count = len(bundle.objects)
        self.helper.connector_logger.info(
            "Sent STIX bundle",
            {**context, "object_count": count, "execution_time_ms": run.execution_ms},
        )
        return f"Enriched {value} with {count} STIX objects{run.status_suffix()}"


def _merge(received: list, added: list) -> list:
    """The objects OpenCTI handed over, followed by what Whisper adds.

    The next step of a playbook only sees what this connector sends. For an
    object in both lists, such as the seed, the received version wins and
    Whisper's fills in what it lacks.
    """
    merged = {o["id"]: o for o in received if isinstance(o, dict) and o.get("id")}
    for stix_object in added:
        known = merged.get(stix_object.id)
        if known is None:
            merged[stix_object.id] = stix_object
        else:
            merged[stix_object.id] = {**json.loads(stix_object.serialize()), **known}
    return list(merged.values())
