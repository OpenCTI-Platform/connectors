import threading
from datetime import datetime, timezone
from urllib import parse

from .constants import THREAT_MAP_TYPE_MAPPER
from .rf_to_stix2 import ConversionError, IntrusionSet


class ThreatMap(threading.Thread):
    def __init__(self, helper, rfapi, tlp, links_sources=None):
        threading.Thread.__init__(self)
        self.helper = helper
        self.rfapi = rfapi
        self.tlp = tlp
        self.links_sources = links_sources

    def run(self):
        work_id = None
        try:
            # Get the current state
            now = datetime.now()
            current_timestamp = int(datetime.timestamp(now))
            current_state = self.helper.get_state() or {}

            if current_state is not None and "last_threat_maps_run" in current_state:
                last_threat_maps_run = current_state["last_threat_maps_run"]

                self.helper.connector_logger.info(
                    "[CONNECTOR] Connector last threat maps run",
                    {"last_run_datetime": last_threat_maps_run},
                )
            else:
                self.helper.connector_logger.info(
                    "[CONNECTOR] Connector has never run..."
                )

            # Friendly name will be displayed on OpenCTI platform
            friendly_name = "Recorded Future Threat Maps"

            work_id = self.helper.api.work.initiate_work(
                self.helper.connect_id, friendly_name
            )

            self.helper.connector_logger.info(
                "[THREAT MAPS] Pulling threat maps entities..."
            )

            # Main process to import Threat Maps
            threat_maps = self.rfapi.get_threat_maps()
            links_had_failure = False
            for threat_map in threat_maps:
                threat_map_url = parse.quote(threat_map["url"], safe="/")
                entities_mapped = self.rfapi.get_entities_mapped(threat_map_url)
                entities_mapped_ids = []

                for entity_mapped in entities_mapped:
                    # Create a list of all entities in threat map
                    entities_mapped_ids.append(entity_mapped["id"])

                info_msg = (
                    f"[THREAT MAPS] Getting {len(entities_mapped_ids)} entities for"
                    f" {threat_map['type']} threat map and links entities..."
                )
                self.helper.connector_logger.info(info_msg)

                # Getting all entities (TA or Malware) with their links
                entities_mapped_with_links = self.rfapi.get_entities_links(
                    entities_mapped_ids, self.links_sources
                )
                if (
                    entities_mapped_with_links is None
                    or getattr(self.rfapi, "last_links_batch_failed", False) is True
                ):
                    links_had_failure = True

                if entities_mapped_with_links is not None:
                    total_mapped_entities = len(entities_mapped_ids)

                    for entity_with_links in entities_mapped_with_links:
                        for key, threat_map_type in THREAT_MAP_TYPE_MAPPER.items():
                            if threat_map["type"] == key:
                                # Convert into stix object
                                _name = entity_with_links["entity"]["name"]
                                _type = entity_with_links["entity"]["type"].replace(
                                    "type:", ""
                                )
                                entity_kwargs = {"tlp": self.tlp}
                                if threat_map_type["class"] is IntrusionSet:
                                    # Map Recorded Future "AKA" alias data so OpenCTI
                                    # can deduplicate Intrusion Sets across feeds
                                    entity_kwargs["aliases"] = (
                                        self.rfapi.get_entity_aliases(
                                            entity_with_links["entity"]["id"]
                                        )
                                    )
                                entity_to_stix2 = threat_map_type["class"](
                                    _name, _type, **entity_kwargs
                                )

                                try:
                                    # Map data with related entities
                                    entity_to_stix2.map_data(
                                        entity_with_links, self.tlp
                                    )

                                    # Create bundle
                                    entity_to_stix2.build_bundle(entity_to_stix2)
                                    bundle = entity_to_stix2.to_stix_bundle()
                                except ConversionError as err:
                                    # Skip this entity only, so one unsupported
                                    # related entity does not abort the whole run
                                    total_mapped_entities -= 1
                                    self.helper.connector_logger.warning(
                                        "[THREAT MAPS] Skipping entity that could not be converted",
                                        meta={
                                            "entity": _name,
                                            "type": _type,
                                            "threat_map": threat_map["type"],
                                            "error": str(err),
                                        },
                                    )
                                    continue

                                self.helper.connector_logger.info(
                                    "[THREAT MAPS] Sending Bundle to server with "
                                    + str(len(bundle.objects))
                                    + " objects"
                                )

                                total_mapped_entities -= 1

                                self.helper.connector_logger.info(
                                    "[THREAT MAPS] Remaining "
                                    + str(total_mapped_entities)
                                    + " entities with their links to import for "
                                    + threat_map["type"]
                                    + " threat map"
                                )

                                # Send stix bundle for ingestion
                                self.helper.send_stix2_bundle(
                                    bundle.serialize(),
                                    work_id=work_id,
                                )

            current_state = self.helper.get_state() or {}
            last_run_datetime = datetime.fromtimestamp(
                current_timestamp, tz=timezone.utc
            ).strftime("%Y-%m-%d %H:%M:%S")
            current_state.update({"last_threat_maps_run": last_run_datetime})
            self.helper.set_state(state=current_state)

            if links_had_failure:
                message = (
                    f"{self.helper.connect_name} connector completed Threat Maps "
                    "with one or more Links API batch failures"
                )
                self.helper.api.work.to_processed(work_id, message, in_error=True)
            else:
                message = f"{self.helper.connect_name} connector successfully run for Threat Maps"
                self.helper.api.work.to_processed(work_id, message)

        except Exception as err:
            self.helper.connector_logger.error(str(err))
            # The state is not saved on failure, so the checkpoint is kept
            if work_id is not None:
                try:
                    self.helper.api.work.to_processed(work_id, str(err), in_error=True)
                except Exception as close_err:
                    # Keep the original error as the reported one
                    self.helper.connector_logger.warning(
                        "[THREAT MAPS] Work could not be closed in error",
                        meta={"work_id": work_id, "error": str(close_err)},
                    )
