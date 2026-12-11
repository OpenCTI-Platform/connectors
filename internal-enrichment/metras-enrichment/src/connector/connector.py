"""Metras Enrichment connector (INTERNAL_ENRICHMENT).

Answers "have I seen this in my fleet?" for IPv4-Addr / file-hash observables by
querying Metras, returning context Notes + System-identity links.
"""

from collections.abc import Callable
from typing import Any

from connector.converter_to_stix import ConverterToStix
from connector.settings import ConnectorSettings
from connector.utils import refang
from connectors_sdk import InternalEnrichmentConnector
from metras_client import MetrasAPIError, MetrasClient
from pycti import OpenCTIConnectorHelper

_AUTH_STATUS = (401, 403)


class MetrasEnrichmentConnector:

    _MARKING_TO_LEVEL = {
        "marking-definition--613f2e26-407d-48c7-9eba-b56c171b6f0c": "TLP:WHITE",
        "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da": "TLP:GREEN",
        "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82": "TLP:AMBER",
        "marking-definition--826578e1-40ad-459f-bc73-ede076f81f37": "TLP:AMBER+STRICT",
        "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed": "TLP:RED",
    }
    # OpenCTI scope names vs STIX SCO type names that differ.
    _SCOPE_ALIASES = {"file": "stixfile"}

    def __init__(
        self, config: ConnectorSettings, helper: OpenCTIConnectorHelper
    ) -> None:
        self.config = config
        self.helper = helper
        cfg = config.metras
        self.client = MetrasClient(
            helper=helper,
            base_url=str(cfg.api_base_url),
            api_key=cfg.api_key.get_secret_value(),
            verify_ssl=cfg.verify_ssl,
        )
        self.converter = ConverterToStix(helper)
        self._errors = []
        self._auth_error: MetrasAPIError | None = None
        self._successes = 0

    # ------------------------------------------------------------------ #
    def run(self) -> None:
        try:
            self.client.ping()
            self.helper.connector_logger.info(
                "[CONNECTOR] Metras API connection verified"
            )
        except MetrasAPIError as exc:
            self.helper.connector_logger.error(
                "[CONNECTOR] Metras API ping failed at startup",
                meta={"error": str(exc)},
            )
            # Listener still starts so the connector registers; per-message calls
            # will surface auth errors clearly to the analyst.
        self.helper.listen(message_callback=self.process_message)

    # --- Scope + TLP helpers ---
    def entity_in_scope(self, stix_type: str) -> bool:
        scopes = [s.lower() for s in self.config.connector.scope]
        entity_type = self._SCOPE_ALIASES.get(stix_type.lower(), stix_type.lower())
        return entity_type in scopes

    def _get_tlp_levels(self, stix_entity) -> list[str]:
        """Return the TLP levels ('TLP:XXX') of the known TLP markings of the entity."""
        markings = (stix_entity or {}).get("object_marking_refs") or []
        levels = []
        for m in markings:
            mid = m if isinstance(m, str) else m.get("standard_id", m.get("id", ""))
            level = self._MARKING_TO_LEVEL.get(mid)
            if level:
                levels.append(level)
        return levels

    def _safe(self, func: Callable, *args, **kwargs) -> Any:
        try:
            result = func(*args, **kwargs)
            self._successes += 1
            return result
        except Exception as exc:  # noqa: BLE001
            self.helper.connector_logger.error(
                f"[CONNECTOR] {getattr(func, '__name__', 'call')} failed",
                meta={"error": str(exc)},
            )
            self._errors.append(str(exc))
            if isinstance(exc, MetrasAPIError) and exc.status_code in _AUTH_STATUS:
                self._auth_error = exc
            return None

    # ------------------------------------------------------------------ #
    @staticmethod
    def _resolve_stix_id(data, stix_entity) -> str | None:
        """Resolve the enriched entity's STIX id: standard_id, then the stix_entity id.

        Never the internal OpenCTI database id (not a valid STIX reference — would
        produce inconsistent object_refs/relationships).
        """
        enrichment_entity = data.get("enrichment_entity") or {}
        return enrichment_entity.get("standard_id") or stix_entity.get("id")

    def _send_bundle(self, stix_objects: list) -> list:
        """Serialize and send a STIX bundle. Empty input is a no-op."""
        if not stix_objects:
            return []
        bundle = self.helper.stix2_create_bundle(stix_objects)
        return self.helper.send_stix2_bundle(bundle, cleanup_inconsistent_bundle=True)

    def process_message(self, data: dict) -> str:
        # Playbook-compatible (playbook_compatible=True): the original bundle is
        # returned on every no-enrichment / failure path so a playbook can continue
        # to its next step instead of breaking.
        stix_objects = data.get("stix_objects") or []
        stix_entity = data.get("stix_entity") or {}
        obs_type = (stix_entity.get("type") or "").lower()
        obs_id = self._resolve_stix_id(data, stix_entity)

        try:
            if not obs_id:
                self._send_bundle(stix_objects)
                return "[CONNECTOR] No STIX id resolved; original bundle returned"

            tlp_levels = self._get_tlp_levels(stix_entity)
            max_tlp = self.config.connector.max_tlp
            if not InternalEnrichmentConnector.is_entity_tlp_allowed(
                tlp_levels, max_tlp
            ):
                self.helper.connector_logger.info(
                    "[CONNECTOR] Skipped: TLP exceeds max",
                    meta={"tlp": tlp_levels, "max": max_tlp},
                )
                self._send_bundle(stix_objects)
                return (
                    f"[CONNECTOR] Skipped: TLP {', '.join(tlp_levels)} exceeds max "
                    f"{max_tlp}; original bundle returned"
                )

            if not self.entity_in_scope(obs_type):
                self._send_bundle(stix_objects)
                return f"[CONNECTOR] {obs_type} not in scope; original bundle returned"

            self._errors, self._successes = [], 0
            self._auth_error = None
            handlers = {
                "ipv4-addr": self._enrich_ipv4,
                "stixfile": self._enrich_file,
                "file": self._enrich_file,
            }
            handler = handlers.get(obs_type)
            if not handler:
                self._send_bundle(stix_objects)
                return (
                    f"[CONNECTOR] Unsupported type {obs_type}; original bundle returned"
                )

            new_objects = handler(stix_entity, obs_id)

            if self._successes == 0 and self._errors:
                # Every external lookup failed — surface it in the logs but still
                # pass the original bundle through so the playbook is not broken.
                self.helper.connector_logger.error(
                    "[CONNECTOR] All Metras lookups failed",
                    meta={"error": self._errors[0]},
                )
                if self._auth_error:
                    # A rejected API key is not "no data": raise it so the work
                    # shows the error (the original bundle is sent below).
                    raise self._auth_error
                self._send_bundle(stix_objects)
                return "[CONNECTOR] All Metras lookups failed; original bundle returned"

            if new_objects:
                enriched = stix_objects + [self.converter.author_object()] + new_objects
                sent = self._send_bundle(enriched)
                return f"[CONNECTOR] Sent {len(sent)} bundle(s)"

            self._send_bundle(stix_objects)
            return "[CONNECTOR] No Metras fleet data found; original bundle returned"
        except Exception as err:  # noqa: BLE001
            self.helper.connector_logger.error(
                "[CONNECTOR] Error", meta={"error": str(err)}
            )
            self._send_bundle(stix_objects)
            if isinstance(err, MetrasAPIError) and err.status_code in _AUTH_STATUS:
                raise
            return (
                f"[CONNECTOR] Error during enrichment ({err}); original bundle returned"
            )

    # ------------------------------------------------------------------ #
    def _enrich_ipv4(self, stix_entity: dict, obs_id: str) -> list:
        ip = refang(stix_entity.get("value", ""))
        # Guard against a missing/empty value: querying Metras with agent_ip=""
        # would issue an unexpectedly broad lookup, so skip instead.
        if not ip:
            self.helper.connector_logger.warning(
                "[CONNECTOR] Skipped IPv4 enrichment: empty observable value",
                meta={"obs_id": obs_id},
            )
            return []
        objects = []
        hits = 0
        notes = []

        alerts = self._safe(self.client.alerts_by_agent_ip, ip) or {}
        alert_data = alerts.get("data") or []
        if alert_data:
            hits += len(alert_data)
            names = ", ".join(
                sorted({a.get("alert_name") or "?" for a in alert_data})[:10]
            )
            notes.append(f"EDR alerts where agent_ip={ip}: {len(alert_data)} ({names})")

        eps = self._safe(self.client.list_endpoints, interface_ip=ip) or {}
        endpoints = eps.get("endpoints") or []
        for ep in endpoints:
            system = self.converter.create_system(
                ep.get("name"),
                description=f"Metras endpoint (os={ep.get('os', 'n/a')})",
            )
            if system:
                objects.append(system)
                objects.append(
                    self.converter.create_relationship(
                        obs_id, "related-to", system["id"]
                    )
                )
        if endpoints:
            notes.append(
                f"Matches {len(endpoints)} fleet endpoint(s): "
                + ", ".join(e.get("name") or "?" for e in endpoints[:10])
            )

        if notes:
            header = (
                f"Metras fleet hits: {hits} event(s), {len(endpoints)} endpoint(s)."
            )
            objects.append(
                self.converter.create_note(
                    obs_id,
                    "Metras fleet context",
                    header + "\n" + "\n".join(notes),
                    labels=["metras"],
                )
            )
        return objects

    def _enrich_file(self, stix_entity: dict, obs_id: str) -> list:
        hashes = stix_entity.get("hashes") or {}
        sha256 = hashes.get("SHA-256") or hashes.get("SHA256")
        sha1 = hashes.get("SHA-1") or hashes.get("SHA1")
        md5 = hashes.get("MD5")
        objects = []
        binary = None

        if sha256 or sha1:
            res = self._safe(self.client.binary_by_hash, sha256=sha256, sha1=sha1) or {}
            data = res.get("data") or []
            binary = data[0] if data else None
        if binary is None and md5:
            res = self._safe(self.client.binary_details, md5=md5) or {}
            data = res.get("data") or []
            binary = data[0] if data else (res if res.get("md5") else None)

        if not binary:
            return objects

        first_seen = binary.get("first_seen")
        last_seen = binary.get("last_seen")
        content = "\n".join(
            [
                f"Name: {binary.get('name', 'n/a')}",
                f"Publisher: {binary.get('publisher', 'n/a')}",
                f"Signer: {binary.get('signer', 'n/a')}",
                f"Signature: {binary.get('signature_status', 'n/a')}",
                f"Runnability: {binary.get('runnability_status', 'n/a')}",
                f"First seen: {first_seen or 'n/a'}",
                f"Last seen: {last_seen or 'n/a'}",
                f"First endpoint: {binary.get('first_endpoint_name', 'n/a')}",
            ]
        )
        objects.append(
            self.converter.create_note(
                obs_id, "Metras binary inventory", content, labels=["metras"]
            )
        )
        ep = binary.get("first_endpoint_name")
        if ep:
            system = self.converter.create_system(ep, description="Metras endpoint")
            if system:
                objects.append(system)
                objects.append(
                    self.converter.create_relationship(
                        obs_id, "related-to", system["id"]
                    )
                )
        return objects
