"""
MISP Intel Stream Connector

This connector streams threat intelligence from OpenCTI to MISP,
creating, updating, and deleting MISP events from OpenCTI containers
(reports, groupings, case-incidents, case-rfi, case-rft).
"""

import queue
import threading
import traceback
from typing import Dict, List, Optional

from pycti import OpenCTIConnectorHelper

from .api_handler import MispApiHandler, MispApiHandlerError
from .event_tags import get_marking_tag, get_removed_container_values
from .utils import (
    convert_stix_bundle_to_misp_event,
    get_container_type,
    is_supported_container_type,
)


class MispIntelConnector:
    """
    MISP Intel Stream Connector

    This connector listens to the OpenCTI live stream and synchronizes container objects
    (reports, groupings, cases) with MISP by creating/updating/deleting MISP events.

    The OpenCTI container ID is used directly as the MISP event UUID for seamless mapping
    between the two platforms. Uses a queue-based architecture to handle long-running
    operations without timing out.
    """

    def __init__(self, config):
        """Initialize the connector with necessary configurations"""

        # Store configuration and create helper
        self.config = config
        self.helper = OpenCTIConnectorHelper(self.config.model_dump_pycti())
        self.api = MispApiHandler(self.helper, self.config)

        # Initialize queue for processing create/update events
        # We use a queue to avoid stream timeouts (30 seconds) when processing large containers
        self.work_queue = queue.Queue(
            maxsize=100
        )  # Limit queue size to prevent memory issues
        self.worker_thread = None
        self.stop_worker = threading.Event()

        # Test connection on startup
        if not self.api.test_connection():
            self.helper.connector_logger.warning(
                "Could not verify connection to MISP. Will attempt operations anyway."
            )

        self.helper.connector_logger.info(
            "MISP Intel connector initialized",
            {
                "misp_url": self.config.misp.url,
                "opencti_url": self.helper.api.api_url,
            },
        )

    def _check_stream_id(self) -> None:
        """
        Verify that stream_id is configured properly
        :return: None
        """
        if (
            self.helper.connect_live_stream_id is None
            or self.helper.connect_live_stream_id == "ChangeMe"
        ):
            raise ValueError("Missing stream ID, please check your configurations.")

    def _resolve_container_references(self, container_data: Dict) -> Dict:
        """
        Fully resolve a container and all its references from OpenCTI
        :param container_data: Container STIX data from stream
        :return: Complete STIX bundle with all references
        """
        container_id = self.helper.get_attribute_in_extension("id", container_data)
        container_type = get_container_type(container_data)

        self.helper.connector_logger.info(
            f"Resolving {container_type} with ID {container_id}"
        )

        # Map container types to entity types for the API
        entity_type_mapping = {
            "report": "Report",
            "grouping": "Grouping",
            "case-incident": "Case-Incident",
            "case-rfi": "Case-Rfi",
            "case-rft": "Case-Rft",
        }

        entity_type = entity_type_mapping.get(container_type)
        if not entity_type:
            self.helper.connector_logger.warning(
                "Unsupported container type",
                meta={"container_type": container_type, "container_id": container_id},
            )
            return None

        # Use the same method as export-file-stix to get the FULL bundle with all content
        # This will include the container, all its content (indicators, observables, etc.),
        # and all relationships
        self.helper.connector_logger.info(
            f"Fetching full STIX bundle for {entity_type} {container_id}"
        )

        stix_bundle = self.helper.api.stix2.get_stix_bundle_or_object_from_entity_id(
            entity_type=entity_type,
            entity_id=container_id,
            mode="full",  # Get FULL bundle with all content
            access_filter=None,  # No access filter for now
        )

        if not stix_bundle:
            self.helper.connector_logger.warning(
                f"Could not fetch full bundle for {container_id}"
            )
            return None

        # Log bundle content for debugging
        objects = stix_bundle.get("objects", [])
        object_types = {}
        for obj in objects:
            obj_type = obj.get("type", "unknown")
            object_types[obj_type] = object_types.get(obj_type, 0) + 1

        self.helper.connector_logger.info(
            f"Generated STIX bundle with {len(objects)} objects",
            {"object_types": object_types},
        )

        return stix_bundle

    def _find_existing_misp_event_uuid(self, container: Dict) -> Optional[str]:
        """
        Check if the container has an external reference from MISP with a valid external_id
        that still exists in MISP. Used in MISP-to-MISP mode to detect round-trip events.

        Filters out refs whose event no longer exists in MISP.
        Returns the first valid UUID found, or None if no valid match exists.

        :param container: Container STIX data
        :return: MISP event UUID if at least one valid match found, None otherwise
        """
        if not container or "external_references" not in container:
            return None

        container_id = self.helper.get_attribute_in_extension("id", container)

        misp_refs = []
        for ext_ref in container["external_references"]:
            if ext_ref.get("source_name", "").lower() == "misp" and ext_ref.get(
                "external_id"
            ):
                misp_refs.append(ext_ref["external_id"])

        original_misp_refs = misp_refs.copy()

        for misp_ref in misp_refs.copy():
            # Check if the external_id still exists in MISP. A failing lookup
            # raises: falling back to None would create a duplicate MISP event.
            if not self.api.get_event_by_uuid(misp_ref):
                misp_refs.remove(misp_ref)

        if not misp_refs:
            if not original_misp_refs:
                self.helper.connector_logger.info(
                    "[MISP-TO-MISP] No MISP external reference found for container",
                    {"container_id": container_id},
                )
            else:
                self.helper.connector_logger.info(
                    "[MISP-TO-MISP] MISP external references found for "
                    "container, but none still exist in MISP",
                    {
                        "container_id": container_id,
                        "misp_refs_count": len(original_misp_refs),
                        "misp_refs": original_misp_refs,
                    },
                )
            return None

        if len(misp_refs) == 1:
            self.helper.connector_logger.info(
                "[MISP-TO-MISP] Found existing MISP external reference",
                {
                    "container_id": container_id,
                    "misp_event_uuid": misp_refs[0],
                },
            )

        if len(misp_refs) > 1:
            self.helper.connector_logger.warning(
                "[MISP-TO-MISP] Multiple MISP external references found, "
                "taking the first one",
                {
                    "container_id": container_id,
                    "misp_event_uuid": misp_refs[0],
                    "misp_refs_count": len(misp_refs),
                    "misp_refs": misp_refs,
                },
            )

        return misp_refs[0]

    def _create_misp_event(self, container_data: Dict) -> Optional[Dict]:
        """
        Create a MISP event from an OpenCTI container
        :param container_data: Container STIX data
        :return: Created MISP event data, or None when there is nothing to create
        :raises Exception: any failure of the creation, to the caller
        """
        container_id = self.helper.get_attribute_in_extension("id", container_data)

        # MISP-to-MISP round-trip detection:
        # Check if this container already has a MISP external reference,
        # meaning it was originally imported from MISP. If so, update
        # the existing MISP event instead of creating a duplicate.
        # _find_existing_misp_event_uuid already verifies the event exists in MISP.
        if self.config.misp.detect_round_trip:
            existing_uuid = self._find_existing_misp_event_uuid(container_data)
            if existing_uuid:
                self.helper.connector_logger.info(
                    "[MISP-TO-MISP] Updating existing MISP event "
                    "instead of creating a duplicate",
                    {
                        "misp_event_uuid": existing_uuid,
                        "opencti_id": container_id,
                    },
                )
                updated = self._update_misp_event(container_data, existing_uuid)
                if not updated:
                    self.helper.connector_logger.warning(
                        "[MISP-TO-MISP] Existing MISP event was not updated",
                        meta={
                            "misp_event_uuid": existing_uuid,
                            "opencti_id": container_id,
                        },
                    )
                return None

        # Resolve full container with references
        stix_bundle = self._resolve_container_references(container_data)
        if not stix_bundle:
            return None

        # Convert STIX bundle to MISP event format
        # Pass the container_id as the custom UUID for direct mapping
        misp_event_data = convert_stix_bundle_to_misp_event(
            stix_bundle, self.helper, self.config, custom_uuid=container_id
        )
        if not misp_event_data:
            self.helper.connector_logger.warning(
                "No MISP event data from the STIX bundle, nothing to create",
                meta={"container_id": container_id},
            )
            return None

        # Create event in MISP
        try:
            result = self.api.create_event(misp_event_data)
        except MispApiHandlerError as err:
            # The MISP event is saved but some steps failed (for example the
            # publication): link it to the container like a success, then
            # report the failure.
            if err.event:
                try:
                    self._add_misp_external_reference(
                        container_id, err.event, misp_event_data
                    )
                except Exception as link_err:
                    self.helper.connector_logger.warning(
                        "Could not add the MISP external reference to the "
                        "container after a partial creation",
                        meta={"container_id": container_id, "error": str(link_err)},
                    )
            raise

        if result:
            self.helper.connector_logger.info(
                "[CREATE] MISP event created",
                {
                    "misp_event_id": result.get("id"),
                    "misp_event_uuid": result.get("uuid"),
                    "opencti_id": container_id,
                },
            )

            # Add external reference back to OpenCTI
            self._add_misp_external_reference(container_id, result, misp_event_data)

            return result

        return None

    def _add_misp_external_reference(
        self, container_id: str, misp_event: Dict, misp_event_data: Dict
    ) -> None:
        """
        Add an external reference to the MISP event on the OpenCTI container.

        :param container_id: OpenCTI container ID
        :param misp_event: MISP event as saved in MISP (with its id and uuid)
        :param misp_event_data: MISP event data sent to MISP (for its info)
        :return: None
        """
        if not (misp_event.get("id") and misp_event.get("uuid")):
            return

        misp_event_url = f"{self.config.misp.url}/events/view/{misp_event['id']}"
        external_reference = self.helper.api.external_reference.create(
            source_name="MISP",
            external_id=misp_event["uuid"],
            url=misp_event_url,
            description=f"MISP Event: {misp_event_data.get('info', 'Unknown')}",
        )

        # Add external reference to the container
        self.helper.api.stix_domain_object.add_external_reference(
            id=container_id,
            external_reference_id=external_reference["id"],
        )

        self.helper.connector_logger.info(
            "Added MISP external reference to container",
            meta={"container_id": container_id, "misp_url": misp_event_url},
        )

    def _update_misp_event(
        self,
        container_data: Dict,
        misp_event_uuid: str,
        tags_to_remove: Optional[List[str]] = None,
    ) -> bool:
        """
        Update an existing MISP event from an OpenCTI container
        :param container_data: Container STIX data
        :param misp_event_uuid: UUID of the MISP event to update
        :param tags_to_remove: Event tags of removed markings/report types
        :return: True if successful, False when there is nothing to update
        :raises Exception: any failure of the update, to the caller
        """
        container_id = self.helper.get_attribute_in_extension("id", container_data)

        # Resolve full container with references
        stix_bundle = self._resolve_container_references(container_data)
        if not stix_bundle:
            return False

        # Convert STIX bundle to MISP event format. Use the UUID of the
        # event being updated, which differs from the container id in
        # MISP-to-MISP round-trip mode: the description report UUID derives
        # from it, so the report always belongs to the updated event.
        misp_event_data = convert_stix_bundle_to_misp_event(
            stix_bundle, self.helper, self.config, custom_uuid=misp_event_uuid
        )
        if not misp_event_data:
            self.helper.connector_logger.warning(
                "No MISP event data from the STIX bundle, nothing to update",
                meta={"container_id": container_id},
            )
            return False

        # Update event in MISP
        result = self.api.update_event(
            misp_event_uuid, misp_event_data, tags_to_remove=tags_to_remove
        )
        if result:
            self.helper.connector_logger.info(
                "[UPDATE] MISP event updated",
                {"misp_event_uuid": misp_event_uuid, "opencti_id": container_id},
            )
            return True

        return False

    def _resolve_removed_event_tags(
        self,
        removed: Optional[Dict],
        errors: Optional[List[Exception]] = None,
    ) -> List[str]:
        """
        Convert the markings and report types removed from a container to
        the MISP event tags they were converted to.

        A marking that cannot be read is skipped with a warning: the update goes
        on without its tag. The error is appended to ``errors`` so that the
        caller can report it once the update is done.

        :param removed: Removed values, as returned by get_removed_container_values()
        :param errors: Optional list that collects the errors of the skipped markings
        :return: Sorted list of MISP tag names
        """
        if not removed:
            return []

        tags = set()
        allowlist = self.config.misp.get_marking_types_allowlist()
        for marking_id in removed.get("object_marking_refs", []):
            try:
                marking = self.helper.api.marking_definition.read(id=marking_id)
            except Exception as err:
                self.helper.connector_logger.warning(
                    "Could not read removed marking definition",
                    meta={"marking_id": marking_id, "error": str(err)},
                )
                if errors is not None:
                    errors.append(err)
                continue
            if not marking:
                continue
            definition_type = marking.get("definition_type") or ""
            if definition_type.upper() not in allowlist:
                continue
            tag = get_marking_tag(definition_type, marking.get("definition") or "")
            if tag:
                tags.add(tag)

        for report_type in removed.get("report_types", []):
            tags.add(f"report-type:{report_type}")

        return sorted(tags)

    def _delete_misp_event(self, container_id: str) -> bool:
        """
        Delete a MISP event using the container ID as UUID and remove external reference if container still exists.

        A "delete" event in the stream can mean:
        1. The container was actually deleted from OpenCTI
        2. The container no longer matches the stream filter (e.g., label removed)

        In case 2, we need to remove the external reference since the container still exists.

        :param container_id: OpenCTI container ID (which is also the MISP event UUID)
        :return: True if deleted, False when MISP did not delete the event
            (not found, already deleted or refused by MISP)
        :raises MispApiHandlerError: when the external reference of an existing
            container could not be removed. The MISP event is deleted first, then
            the error is raised (``from`` the original one).
        :raises Exception: any failure of the MISP deletion, to the caller (it
            takes precedence over a failed reference removal)
        """
        # Check if the container still exists in OpenCTI
        # If it does, it means the "delete" is due to filter change, not actual deletion
        container = None
        try:
            container = self.helper.api.stix_domain_object.read(id=container_id)
        except Exception as err:
            # If we can't read the container, assume it was deleted and go on
            # with the deletion of the MISP event
            self.helper.connector_logger.warning(
                "[DELETE] Could not read the container, assuming it was deleted",
                meta={"container_id": container_id, "error": str(err)},
            )
        else:
            if not container:
                # Container doesn't exist - it was actually deleted
                self.helper.connector_logger.info(
                    "[DELETE] Container was deleted from OpenCTI",
                    {"container_id": container_id},
                )

        # A failure on a container that exists is not hidden: the MISP event is
        # deleted anyway, then the error is raised
        reference_error: Optional[Exception] = None
        if container:
            try:
                self._remove_misp_external_reference(container, container_id)
            except Exception as err:
                self.helper.connector_logger.warning(
                    "[DELETE] Could not remove the MISP external reference from "
                    "the container",
                    meta={"container_id": container_id, "error": str(err)},
                )
                reference_error = err

        # Delete the MISP event using container_id as the UUID
        # Use hard_delete setting from configuration
        result = self.api.delete_event(container_id, hard=self.config.misp.hard_delete)
        if result:
            delete_type = (
                "hard deleted"
                if self.config.misp.hard_delete
                else "soft deleted (blocklisted)"
            )
            self.helper.connector_logger.info(
                f"[DELETE] MISP event {delete_type}",
                {
                    "container_id": container_id,
                    "misp_event_uuid": container_id,
                    "hard_delete": self.config.misp.hard_delete,
                },
            )
        else:
            self.helper.connector_logger.warning(
                "[DELETE] MISP event not deleted: not found, already deleted "
                "or refused by MISP",
                meta={"container_id": container_id},
            )

        if reference_error is not None:
            if result:
                prefix = "MISP event deleted but removing"
            else:
                prefix = (
                    "MISP event not deleted (not found, already deleted or "
                    "refused) and removing"
                )
            raise MispApiHandlerError(
                f"{prefix} its external reference from the container failed: "
                f"{str(reference_error)}"
            ) from reference_error

        return bool(result)

    def _remove_misp_external_reference(
        self, container: Dict, container_id: str
    ) -> None:
        """
        Remove the MISP external reference from a container that still exists.

        :param container: Container read from OpenCTI
        :param container_id: OpenCTI container ID (which is also the MISP event UUID)
        :raises Exception: any failure of the removal, to the caller
        """
        # Container still exists - remove the external reference
        self.helper.connector_logger.info(
            "[DELETE] Container still exists in OpenCTI, removing external reference",
            {"container_id": container_id},
        )

        # pycti returns a list of nodes, the GraphQL format uses edges/node
        ext_refs = container.get("externalReferences")
        if not ext_refs:
            return
        if isinstance(ext_refs, dict):
            ext_refs = [edge["node"] for edge in ext_refs.get("edges", [])]

        # Look for this connector's own MISP external reference: the MISP event
        # was created with the container ID as UUID, so its reference has the
        # container ID as external_id, and its URL points to the configured MISP
        # instance. Other MISP references (the ones of the MISP import connector,
        # or of another instance the container is exported to) must be left
        # alone.
        own_url_prefix = f"{self.config.misp.url}/events/view/"
        for ext_ref in ext_refs:
            if (
                ext_ref.get("source_name") == "MISP"
                and ext_ref.get("external_id") == container_id
                and (ext_ref.get("url") or "").startswith(own_url_prefix)
            ):
                # Remove this external reference from the container
                self.helper.api.stix_domain_object.remove_external_reference(
                    id=container_id, external_reference_id=ext_ref["id"]
                )
                self.helper.connector_logger.info(
                    "[DELETE] Removed external reference from OpenCTI container",
                    {
                        "container_id": container_id,
                        "external_ref_id": ext_ref["id"],
                    },
                )
                break

    def _worker_process_queue(self) -> None:
        """
        Worker thread that processes items from the queue.
        This runs in a separate thread to avoid stream timeouts.
        """
        self.helper.connector_logger.info("Worker thread started")

        while not self.stop_worker.is_set():
            event_type = None
            container_id = None
            try:
                # Get item from queue with timeout to check stop signal
                try:
                    item = self.work_queue.get(timeout=1)
                except queue.Empty:
                    continue

                # Items are (event_type, container_data, container_id), plus the
                # markings/report types removed from the container for updates
                event_type, container_data, container_id = item[:3]
                removed = item[3] if len(item) > 3 else None

                self.helper.connector_logger.info(
                    f"Worker processing {event_type} for container {container_id}"
                )

                # Process the event based on type
                if event_type == "create":
                    self._create_misp_event(container_data)

                elif event_type == "update":
                    # In MISP-to-MISP round-trip mode, prioritize the original
                    # MISP event UUID from external references over the OpenCTI
                    # container_id to avoid updating a duplicate event.
                    misp_event_uuid = None
                    existing_event = None
                    if self.config.misp.detect_round_trip:
                        alt_uuid = self._find_existing_misp_event_uuid(container_data)
                        if alt_uuid:
                            existing_event = True
                            misp_event_uuid = alt_uuid

                    if not existing_event:
                        # Fallback: use container_id directly as MISP UUID
                        misp_event_uuid = container_id
                        existing_event = self.api.get_event_by_uuid(misp_event_uuid)

                    if existing_event:
                        tag_errors: List[Exception] = []
                        tags_to_remove = self._resolve_removed_event_tags(
                            removed, tag_errors
                        )
                        if tags_to_remove:
                            self._update_misp_event(
                                container_data, misp_event_uuid, tags_to_remove
                            )
                        else:
                            self._update_misp_event(container_data, misp_event_uuid)

                        # The update ran without the tags of the markings that
                        # could not be read: report it now that it is done
                        if tag_errors:
                            raise MispApiHandlerError(
                                "MISP event update incomplete: could not read "
                                f"{len(tag_errors)} removed marking definition(s), "
                                f"their tags were not removed: {tag_errors[0]}"
                            ) from tag_errors[0]
                    else:
                        # If no existing event, create a new one
                        self.helper.connector_logger.info(
                            f"No existing MISP event found for {container_id}, creating new event"
                        )
                        self._create_misp_event(container_data)

                # Mark task as done
                self.work_queue.task_done()

            except Exception as err:
                # Top-level handler of the worker thread: every failure of an
                # event ends here, with its original message. It must not
                # raise, otherwise the thread dies and queued events are lost.
                # error() also logs the traceback.
                self.helper.connector_logger.error(
                    "Failed to process queued event",
                    meta={
                        "event_type": event_type,
                        "container_id": container_id,
                        "error": str(err),
                    },
                )
                # Continue processing even if one item fails
                try:
                    self.work_queue.task_done()
                except ValueError:
                    # task_done() was already called for this item
                    pass

        self.helper.connector_logger.info("Worker thread stopped")

    def _process_message(self, msg) -> None:
        """
        Process a stream message and handle create/update/delete events.
        This method quickly processes messages to avoid stream timeouts.
        Create/update operations are queued for processing by worker thread.
        Delete operations are handled immediately as they are fast.

        :param msg: SSE Event object from pycti stream
        :return: None
        """
        event_type = None
        container_id = None

        try:
            # Log that we received a message
            self.helper.connector_logger.info("Stream message received")

            # Parse SSE Event object
            # msg has attributes: data (JSON string), id, event (create/update/delete)
            import json

            # Parse the JSON data from the SSE event
            if hasattr(msg, "data"):
                try:
                    payload = json.loads(msg.data)
                except json.JSONDecodeError as e:
                    self.helper.connector_logger.error(f"Invalid JSON in stream: {e}")
                    return
            else:
                self.helper.connector_logger.error("No data in stream message")
                return

            # Get the event type from SSE event
            event_type = msg.event if hasattr(msg, "event") else "create"

            # In case of initial messages, event type may not be defined
            if not event_type or event_type == "message":
                event_type = "create"

            # Extract the STIX data from the payload
            data = payload.get("data", {})

            # Log what we received
            data_type = data.get("type", "unknown") if data else "unknown"
            self.helper.connector_logger.debug(
                "Processing stream event",
                {
                    "event_type": event_type,
                    "data_type": data_type,
                    "msg_id": msg.id if hasattr(msg, "id") else "unknown",
                },
            )

            # Check if we have data and if it's a supported container type
            if not data:
                self.helper.connector_logger.debug("No data in stream message")
                return

            if not is_supported_container_type(data):
                self.helper.connector_logger.debug(
                    f"Skipping unsupported type: {data.get('type', 'unknown')}"
                )
                return

            container_id = self.helper.get_attribute_in_extension("id", data)
            container_type = get_container_type(data)

            self.helper.connector_logger.info(
                f"Received {event_type} event for {container_type}",
                {"container_id": container_id, "stix_type": data.get("type")},
            )

            # Handle delete events immediately (they are fast)
            if event_type == "delete":
                # Since we use container_id as MISP UUID, we can delete directly
                self.helper.connector_logger.info(
                    "Deleting MISP event for container",
                    {"container_id": container_id},
                )

                # Delete the MISP event using container_id as UUID
                self._delete_misp_event(container_id)
            else:
                # Queue create/update events for processing by worker thread
                # This avoids stream timeouts for large containers
                item = (event_type, data, container_id)
                if event_type == "update":
                    # The stream context is not available anymore when the
                    # worker processes the item, so compute removals now
                    removed = get_removed_container_values(data, payload.get("context"))
                    if removed:
                        item += (removed,)
                try:
                    # Try to add to queue without blocking
                    self.work_queue.put_nowait(item)
                    self.helper.connector_logger.info(
                        f"Queued {event_type} event for {container_type}",
                        {
                            "container_id": container_id,
                            "queue_size": self.work_queue.qsize(),
                        },
                    )
                except queue.Full:
                    self.helper.connector_logger.error(
                        f"Work queue is full! Cannot queue {event_type} for {container_id}",
                        {"queue_size": self.work_queue.qsize()},
                    )

        except Exception as err:
            # Top-level handler of the stream callback: every failure of a
            # message ends here, with its original message. It must not raise:
            # pycti would stop the whole connector and replay the message on
            # restart. error() also logs the traceback.
            self.helper.connector_logger.error(
                "Failed to process stream message",
                meta={
                    "event_type": event_type,
                    "container_id": container_id,
                    "error": str(err),
                },
            )

    def start(self) -> None:
        """
        Start the connector
        """
        self._check_stream_id()

        # Start the worker thread
        self.stop_worker.clear()
        self.worker_thread = threading.Thread(
            target=self._worker_process_queue,
            name="MispIntelWorker",
            daemon=False,  # Not daemon so it keeps running
        )
        self.worker_thread.start()

        self.helper.connector_logger.info(
            "Starting MISP Intel connector with worker thread..."
        )

        # Start listening to the stream - this should block
        # The listen_stream method handles its own exceptions
        self.helper.listen_stream(self._process_message)

    def stop(self) -> None:
        """
        Stop the connector and worker thread
        """
        self.helper.connector_logger.info("Stopping MISP Intel connector...")

        # Signal worker to stop
        self.stop_worker.set()

        # Wait for queue to be processed (max 10 seconds)
        try:
            self.work_queue.join()
        except Exception:
            pass

        # Wait for worker thread to stop
        if self.worker_thread and self.worker_thread.is_alive():
            self.worker_thread.join(timeout=5)
            if self.worker_thread.is_alive():
                self.helper.connector_logger.warning(
                    "Worker thread did not stop cleanly"
                )

        self.helper.connector_logger.info("MISP Intel connector stopped")


def main():
    """Main entry point for direct testing"""
    try:
        # Import the config loader
        import os
        import sys

        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from models import ConfigLoader

        # Load configuration
        config = ConfigLoader()
        config.setup_proxy_env()

        # Create and start connector
        connector = MispIntelConnector(config)
        connector.start()
    except Exception as e:
        print(f"Error starting connector: {str(e)}")
        traceback.print_exc()
        exit(1)


if __name__ == "__main__":
    main()
