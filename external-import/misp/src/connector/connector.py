from datetime import datetime, timedelta, timezone
from enum import Enum, auto
from typing import TYPE_CHECKING, Any

from api_client.client import MISPClient
from connector.use_cases import ConverterError, EventConverter
from connectors_sdk import (
    ConnectorError,
    DataConversionError,
    ErrorStore,
    ProviderApiError,
    UnknownError,
)
from exceptions import MispWorkProcessingError
from utils.batch_processor import BatchProcessor
from utils.threats_guesser import ThreatsGuesser
from utils.work_manager import WorkManager

if TYPE_CHECKING:
    import stix2
    from api_client.models import EventRestSearchListItem, ExtendedAttributeItem
    from connector.settings import ConnectorSettings
    from pycti import OpenCTIConnectorHelper

LOG_PREFIX = "[Connector]"


class ProcessingOutcome(Enum):
    """Outcome of processing a STIX bundle within a batch."""

    COMPLETED = auto()
    BUFFERING = auto()


class Misp:
    def __init__(self, config: "ConnectorSettings", helper: "OpenCTIConnectorHelper"):
        self.config = config
        self.helper = helper
        self.logger = helper.connector_logger

        self.client_api: MISPClient = MISPClient(
            url=self.config.misp.url,
            key=self.config.misp.key.get_secret_value(),
            verify_ssl=self.config.misp.ssl_verify,
            certificate=self.config.misp.client_cert,
            timeout=self.config.misp.request_timeout,
            logger=self.logger,
        )

        self.converter = EventConverter(
            logger=self.logger,
            report_type=self.config.misp.report_type,
            report_description_attribute_filters=self.config.misp.report_description_attribute_filters,
            external_reference_base_url=self.config.misp.reference_url
            or self.config.misp.url,
            convert_event_to_report=self.config.misp.create_reports,
            convert_attribute_to_associated_file=self.config.misp.import_with_attachments,
            convert_attribute_to_indicator=self.config.misp.create_indicators,
            convert_attribute_to_observable=self.config.misp.create_observables,
            convert_object_to_observable=self.config.misp.create_object_observables,
            convert_unsupported_object_to_text_observable=self.config.misp.import_unsupported_observables_as_text,
            convert_unsupported_object_to_transparent_text_observable=self.config.misp.import_unsupported_observables_as_text_transparent,
            convert_tag_to_author=self.config.misp.author_from_tags,
            convert_tag_to_label=self.config.misp.create_tags_as_labels,
            convert_tag_to_marking=self.config.misp.markings_from_tags,
            propagate_report_labels=self.config.misp.propagate_labels,
            original_tags_to_keep_as_labels=self.config.misp.keep_original_tags_as_label,
            default_attribute_score=self.config.misp.import_to_ids_no_score,
            guess_threats_from_tags=self.config.misp.guess_threats_from_tags,
            threats_guesser=(
                ThreatsGuesser(self.helper.api)
                if self.config.misp.guess_threats_from_tags
                else None
            ),
            threat_level_score_mapping=self.config.misp.threat_level_score_mapping,
        )

        self.work_manager = WorkManager(self.config, self.helper, self.logger)
        self.batch_processor: "BatchProcessor" = BatchProcessor(
            work_manager=self.work_manager,
            logger=self.logger,
            batch_size=self.config.misp.batch_count,
        )

        self._current_bundle = None
        # Search bound and highest event datetime of the current run, see
        # `_save_event_checkpoint()`.
        self._run_start_date: datetime | None = None
        self._run_max_event_datetime: datetime | None = None
        self._run_handled_max_event_datetime: datetime | None = None
        self._run_handled_max_event_id: str | None = None
        # Event sent again while resuming an interrupted run, see
        # `_validate_event()`.
        self._replayed_event_id: str | None = None

    def _filter_event_attributes_by_timestamp(
        self,
        event: "EventRestSearchListItem",
        since_timestamp: int,
    ) -> tuple[int, int]:
        """Filter event attributes to only those modified since the given timestamp.

        Modifies the event in place, removing attributes (both at event level
        and within objects) whose timestamp is older than `since_timestamp`.
        Objects with no remaining attributes after filtering are removed entirely,
        even if the object-level timestamp is recent: the converter requires at
        least one attribute per object.

        When ALL attributes are filtered out, the first original attribute is
        kept to ensure the converter can produce a valid report with at least
        one object_ref (the resulting observable already exists in OpenCTI from
        a previous run, so the upsert is a no-op).

        Args:
            event: The MISP event to filter (modified in place).
            since_timestamp: Unix timestamp; only attributes with timestamp >= this value are kept.

        Returns:
            Tuple of (total_attributes_before, total_attributes_after) for logging.
        """
        total_before = 0
        total_after = 0

        # Save the first available attribute before filtering, as a fallback
        first_attribute: "ExtendedAttributeItem | None" = None
        if event.Event.Attribute:
            first_attribute = event.Event.Attribute[0]
        elif event.Event.Object:
            for obj in event.Event.Object:
                if obj.Attribute:
                    first_attribute = obj.Attribute[0]
                    break

        # Filter top-level event attributes
        if event.Event.Attribute:
            total_before += len(event.Event.Attribute)
            filtered: list[ExtendedAttributeItem] = [
                attr
                for attr in event.Event.Attribute
                if int(attr.timestamp or "0") >= since_timestamp
            ]
            total_after += len(filtered)
            # Pydantic frozen model — we need to use model internals to mutate
            object.__setattr__(event.Event, "Attribute", filtered)

        # Filter attributes within objects, then remove objects with no remaining attributes.
        # Objects without attributes are dropped even if their own timestamp is recent:
        # the converter always expects at least one attribute (object.Attribute[0]) and
        # there is no meaningful data to send to OpenCTI for an attribute-less object.
        if event.Event.Object:
            remaining_objects = []
            for obj in event.Event.Object:
                if obj.Attribute:
                    total_before += len(obj.Attribute)
                    filtered_obj_attrs: list[ExtendedAttributeItem] = [
                        attr
                        for attr in obj.Attribute
                        if int(attr.timestamp or "0") >= since_timestamp
                    ]
                    total_after += len(filtered_obj_attrs)
                    if filtered_obj_attrs:
                        object.__setattr__(obj, "Attribute", filtered_obj_attrs)
                        remaining_objects.append(obj)
            object.__setattr__(event.Event, "Object", remaining_objects)

        # If everything was filtered out, keep the first original attribute so the
        # converter can produce a valid report with a real object_ref.
        if total_after == 0 and first_attribute is not None:
            self.logger.info(
                "No attributes passed the filter, keeping first attribute "
                "as fallback",
                {
                    "prefix": LOG_PREFIX,
                    "event_id": event.Event.id,
                },
            )
            object.__setattr__(event.Event, "Attribute", [first_attribute])

        return total_before, total_after

    def _get_max_attribute_timestamp(self, event: "EventRestSearchListItem") -> int:
        """Get the maximum attribute timestamp from an event.

        Only considers actual attribute timestamps (event-level and within
        objects), NOT object-level timestamps. This is important because
        the high-water mark is used as the MISP API `attribute_timestamp`
        parameter which only filters on attribute timestamps.

        Args:
            event: The MISP event.

        Returns:
            The highest attribute timestamp found, or 0 if no attributes.
        """
        max_ts = 0

        for attr in event.Event.Attribute or []:
            max_ts = max(max_ts, int(attr.timestamp or "0"))

        for obj in event.Event.Object or []:
            for attr in obj.Attribute or []:
                max_ts = max(max_ts, int(attr.timestamp or "0"))

        return max_ts

    def _check_batch_size_and_flush(
        self,
        all_entities: "list[stix2.v21._STIXBase21]",
    ) -> bool:
        """Check if batch needs to be flushed and flush if necessary.

        Args:
            all_entities: list of entities to be added

        Returns:
            True if the batch was flushed, False otherwise

        """
        if self.batch_processor.should_flush_before_adding(
            incoming_items=all_entities,
            batch_size_limit=self.config.misp.batch_size_limit,
            max_batch_length=self.config.misp.batch_count * 2,
        ):
            self.batch_processor.flush()
            return True
        return False

    def _check_and_add_entities_to_batch(
        self,
        all_entities: "list[stix2.v21._STIXBase21]",
        author: "stix2.Identity",
        markings: "list[stix2.MarkingDefinition]",
    ) -> bool:
        """Add entities to the batch processor.

        Args:
            all_entities: list of entities to add
            author: Author of the entities
            markings: Markings of the entities

        Returns:
            True if the batch was flushed before adding the entities, False otherwise
        """
        flushed = self._check_batch_size_and_flush(all_entities)
        if self.batch_processor.get_current_batch_length() == 0:
            # Add author and markings only at the beginning of a batch
            # to avoid duplicates in case of batch flush during the process.
            self.batch_processor.add_item(author)
            self.batch_processor.add_items(markings)

        self.batch_processor.add_items(all_entities)
        return flushed

    def _flush_batch_processor(self) -> None:
        """Flush any remaining items in the batch processor.

        Raises:
            MispWorkProcessingError: If the batch cannot be sent
        """
        if self.batch_processor.flush():
            self.logger.debug(
                "Batch processor: Flushed remaining items",
                {"prefix": LOG_PREFIX},
            )

    def _save_event_checkpoint(
        self,
        event: "EventRestSearchListItem",
        remaining_objects_count: int,
        attribute_filter: int | None = None,
    ) -> None:
        """Save the resume point of the event being processed.

        Only call it once the objects before this point have been sent, so that
        a failed or interrupted run resumes from the first object not sent.

        Args:
            event: The MISP event being processed
            remaining_objects_count: Number of objects of the event not sent yet
            attribute_filter: Attribute timestamp threshold applied to build the
                event bundle, None if the attributes were not filtered
        """
        # An event sent again while resuming has its own checkpoint, so that
        # the position of the interrupted run does not move back.
        prefix = (
            "replayed_objects"
            if self._replayed_event_id == str(event.Event.id)
            else "remaining_objects"
        )
        new_state: dict[str, str | int | bool | None] = {
            f"{prefix}_count": remaining_objects_count,
            # `remaining_objects_count` is a position in the bundle of this event,
            # built with this attribute filter: both are needed to resume it.
            f"{prefix}_event_id": str(event.Event.id),
            f"{prefix}_attribute_filter": attribute_filter,
        }
        if self._events_in_id_order_with_timestamp():
            # The saved position is only valid in the bundle of the event as it
            # was: an event changed since is sent again from the start.
            new_state[f"{prefix}_event_date"] = self._get_event_datetime(
                event
            ).isoformat()
            # `last_event_date` stays the date the run started from: it is the
            # search bound and the threshold of `_validate_event`, and an event
            # datetime is not a position in a run returned in `Event.id` order.
            # It moves forward once the run completes. It is saved here too, as
            # a first run computes it from the current time, which a resumed
            # run would not find again.
            # Until the run completes, the event id is the position of the run
            # (marked so that a state saved before is not read as one). The
            # highest datetime of the events handled in that order tells which
            # earlier events changed since; the highest of all the events sent
            # is for the checkpoint saved when the run completes.
            if self._run_start_date is not None:
                new_state["last_event_date"] = self._run_start_date.isoformat()
            if self._run_max_event_datetime is not None:
                new_state["remaining_objects_max_event_date"] = (
                    self._run_max_event_datetime.isoformat()
                )
            if self._run_handled_max_event_datetime is not None:
                new_state["remaining_objects_handled_max_event_date"] = (
                    self._run_handled_max_event_datetime.isoformat()
                )
                new_state["remaining_objects_handled_max_event_id"] = (
                    self._run_handled_max_event_id
                )
            if prefix == "replayed_objects" and not remaining_objects_count:
                # Sent entirely: this version is not sent again.
                replayed_events = dict(
                    self.work_manager.get_state().get("replayed_events") or {}
                )
                replayed_events[str(event.Event.id)] = new_state[
                    "replayed_objects_event_date"
                ]
                new_state["replayed_events"] = replayed_events
            new_state["remaining_objects_in_id_order"] = True
        else:
            new_state["last_event_date"] = self._get_event_datetime(event).isoformat()
            if self.work_manager.get_state().get("remaining_objects_in_id_order"):
                # Left by a `date_from` run before the configuration changed.
                new_state["remaining_objects_in_id_order"] = False
                new_state["remaining_objects_max_event_date"] = None
                new_state["remaining_objects_handled_max_event_date"] = None
                new_state["replayed_objects_count"] = 0
                new_state["replayed_events"] = None
        if self.config.misp.datetime_attribute == "date":
            new_state["current_event_id"] = str(event.Event.id)
        self.work_manager.update_state(state_update=new_state)

    def _events_in_id_order_with_timestamp(self) -> bool:
        """Return True when MISP returns the events in `Event.id` order (the
        `date_from` filter) while the connector tracks them with a timestamp
        attribute, so the event datetimes do not grow along the run."""
        return (
            self.config.misp.date_filter_field == "date_from"
            and self.config.misp.datetime_attribute != "date"
        )

    def _checkpoint_state(self, event: "EventRestSearchListItem") -> dict[str, Any]:
        """Return the connector state, with the checkpoint of an event sent again
        while resuming (see `_validate_event()`) under the usual keys.

        Args:
            event: The MISP event being processed

        Returns:
            The connector state
        """
        state = self.work_manager.get_state()
        if self._replayed_event_id != str(event.Event.id):
            return state
        return {
            **state,
            "remaining_objects_count": state.get("replayed_objects_count"),
            "remaining_objects_event_id": state.get("replayed_objects_event_id"),
            "remaining_objects_attribute_filter": state.get(
                "replayed_objects_attribute_filter"
            ),
            "remaining_objects_event_date": state.get("replayed_objects_event_date"),
        }

    def _get_partial_checkpoint(
        self, event: "EventRestSearchListItem"
    ) -> dict[str, Any] | None:
        """Return the saved state if this event was interrupted before being sent
        entirely, None otherwise.

        Args:
            event: The MISP event about to be processed

        Returns:
            The connector state when it holds a partial checkpoint of this event
        """
        state = self._checkpoint_state(event)
        if not state.get("remaining_objects_count"):
            return None
        if self._changed_since_its_checkpoint(event, state):
            return None
        checkpoint_event_id = state.get("remaining_objects_event_id")
        if (
            checkpoint_event_id is None
            and self.config.misp.datetime_attribute == "date"
        ):
            # State saved before `remaining_objects_event_id` existed.
            checkpoint_event_id = state.get("current_event_id")
        if str(checkpoint_event_id) != str(event.Event.id):
            return None
        return state

    def _changed_since_its_checkpoint(
        self, event: "EventRestSearchListItem", state: dict[str, Any]
    ) -> bool:
        """Return True if the checkpoint of this event was saved for another
        version of it: the event changed since it was interrupted, so its
        bundle is not the same and it is sent again from the start.

        Args:
            event: The MISP event about to be processed
            state: The connector state, with the keys of this event's checkpoint

        Returns:
            True if the event changed since its checkpoint was saved
        """
        saved_event_date = state.get("remaining_objects_event_date")
        return (
            str(state.get("remaining_objects_event_id")) == str(event.Event.id)
            and saved_event_date is not None
            and saved_event_date != self._get_event_datetime(event).isoformat()
        )

    def _validate_event(self, event: "EventRestSearchListItem") -> bool:
        """Validate the event.

        Args:
            event: The event to validate

        Returns:
            True if the event is valid, False otherwise

        """
        if (
            self.config.misp.import_owner_orgs
            and event.Event.Org.name not in self.config.misp.import_owner_orgs
        ):
            self.logger.info(
                "Event owner Organization not in `MISP_IMPORT_OWNER_ORGS`, skipping event",
                {
                    "prefix": LOG_PREFIX,
                    "event_owner_organization": event.Event.Org.name,
                },
            )
            return False

        if (
            self.config.misp.import_owner_orgs_not
            and event.Event.Org.name in self.config.misp.import_owner_orgs_not
        ):
            self.logger.info(
                "Event owner Organization in `MISP_IMPORT_OWNER_ORGS_NOT`, skipping event",
                {
                    "prefix": LOG_PREFIX,
                    "event_owner_organization": event.Event.Org.name,
                },
            )
            return False

        if (
            self.config.misp.import_distribution_levels
            and event.Event.distribution
            not in self.config.misp.import_distribution_levels
        ):
            self.logger.info(
                "Event distribution level not in `MISP_IMPORT_DISTRIBUTION_LEVELS`, skipping event",
                {
                    "prefix": LOG_PREFIX,
                    "event_distribution_level": event.Event.distribution,
                },
            )
            return False

        if (
            self.config.misp.import_threat_levels
            and event.Event.threat_level_id not in self.config.misp.import_threat_levels
        ):
            self.logger.info(
                "Event threat level not in `MISP_IMPORT_THREAT_LEVELS`, skipping event",
                {
                    "prefix": LOG_PREFIX,
                    "event_threat_level": event.Event.threat_level_id,
                },
            )
            return False

        if self.config.misp.import_only_published and not event.Event.published:
            self.logger.info(
                "Event not published and `MISP_IMPORT_ONLY_PUBLISHED` enabled, skipping event",
                {
                    "prefix": LOG_PREFIX,
                    "event_published": event.Event.published,
                },
            )
            return False

        current_state = self.work_manager.get_state()
        if self.config.misp.datetime_attribute == "date":
            current_event_id = current_state.get("current_event_id")
            remaining_objects_count = current_state.get("remaining_objects_count")

            if not current_event_id:
                return True

            if int(event.Event.id) < int(current_event_id) or (
                event.Event.id == current_event_id and remaining_objects_count == 0
            ):
                self.logger.info(
                    "Event already processed by the connector, skipping event",
                    {
                        "prefix": LOG_PREFIX,
                        "event_id": event.Event.id,
                    },
                )
                return False
        else:
            last_event_date = current_state.get("last_event_date")
            remaining_objects_count = current_state.get("remaining_objects_count")

            if self._is_handled_by_the_interrupted_run(event, current_state):
                if not self._changed_since_the_interrupted_run(event, current_state):
                    self.logger.info(
                        "Event already processed by the connector, skipping event",
                        {
                            "prefix": LOG_PREFIX,
                            "event_id": event.Event.id,
                            "resumed_event_id": current_state.get(
                                "remaining_objects_event_id"
                            ),
                        },
                    )
                    return False
                self.logger.info(
                    "Event changed since the interrupted run handled it, sending it again",
                    {"prefix": LOG_PREFIX, "event_id": event.Event.id},
                )

            if not last_event_date:
                return True

            event_datetime = self._get_event_datetime(event)
            last_event_datetime = datetime.fromisoformat(last_event_date)
            if event_datetime < last_event_datetime:
                self.logger.info(
                    "Event already processed by the connector, skipping event",
                    {
                        "prefix": LOG_PREFIX,
                        "event_id": event.Event.id,
                        "event_datetime": event_datetime.isoformat(),
                    },
                )
                return False

        return True

    def _is_handled_by_the_interrupted_run(
        self, event: "EventRestSearchListItem", state: dict[str, Any]
    ) -> bool:
        """Return True if an interrupted `date_from` run already handled this
        event: the events come in `Event.id` order, so the events before the
        position of the run, and the position itself once it is complete, were
        handled by it.

        Args:
            event: The MISP event to check
            state: The connector state

        Returns:
            True if the event is not sent again in this run
        """
        position = state.get("remaining_objects_event_id")
        if (
            not self._events_in_id_order_with_timestamp()
            or not state.get("remaining_objects_in_id_order")
            or position is None
        ):
            return False
        event_id, position_id = int(event.Event.id), int(position)
        return event_id < position_id or (
            event_id == position_id and not state.get("remaining_objects_count")
        )

    def _changed_since_the_interrupted_run(
        self, event: "EventRestSearchListItem", state: dict[str, Any]
    ) -> bool:
        """Return True if the event may have changed after the interrupted run
        handled it, or is being sent again already.

        An event changed after it was handled has a datetime above the highest
        one of the events the run handled in `Event.id` order, or equal to it
        for another event than the one that set it (an edit in the same
        second). A version already sent again is not sent a second time.

        Args:
            event: The MISP event to check
            state: The connector state

        Returns:
            True if the event is sent again
        """
        event_id = str(event.Event.id)
        if state.get("replayed_objects_event_id") == event_id and state.get(
            "replayed_objects_count"
        ):
            return True
        event_date = self._get_event_datetime(event).isoformat()
        if (state.get("replayed_events") or {}).get(event_id) == event_date:
            return False  # Already sent again in this version.
        handled_max_event_date = state.get("remaining_objects_handled_max_event_date")
        if handled_max_event_date is None:
            return False
        handled_max = datetime.fromisoformat(handled_max_event_date)
        event_datetime = datetime.fromisoformat(event_date)
        return event_datetime > handled_max or (
            event_datetime == handled_max
            and event_id != state.get("remaining_objects_handled_max_event_id")
        )

    def _get_event_datetime(self, event: "EventRestSearchListItem") -> datetime:
        """Get the datetime of the event based on the configured attribute.

        Args:
            event: The MISP event

        Returns:
            The datetime of the event

        """
        event_datetime_attribute = self.config.misp.datetime_attribute
        event_datetime_value = getattr(event.Event, event_datetime_attribute)

        if event_datetime_attribute in {
            "timestamp",
            "publish_timestamp",
            "sighting_timestamp",
        }:
            event_datetime = datetime.fromtimestamp(
                int(event_datetime_value), tz=timezone.utc
            )
        elif event_datetime_attribute == "date":
            event_datetime = datetime.fromisoformat(event_datetime_value).replace(
                tzinfo=timezone.utc
            )
        else:
            raise ValueError(
                "`MISP_DATETIME_ATTRIBUTE` must be either: 'date', "
                "'timestamp', 'publish_timestamp' or 'sighting_timestamp'"
            )

        return event_datetime

    def _event_already_exists_in_opencti(
        self, event: "EventRestSearchListItem"
    ) -> bool:
        """Check whether this MISP event was already ingested into OpenCTI.

        Looks up the ExternalReference created by the converter (source_name=MISP,
        external_id=event.uuid). This is timezone-independent and relies solely
        on the MISP event UUID.

        Args:
            event: The MISP event to check.

        Returns:
            True if the event was already ingested, False otherwise.
        """
        result = self.helper.api.query(
            """
            query CheckMISPEvent($filters: FilterGroup) {
              externalReferences(first: 1, filters: $filters) {
                edges { node { id } }
              }
            }
            """,
            {
                "filters": {
                    "mode": "and",
                    "filters": [
                        {
                            "key": "external_id",
                            "values": [event.Event.uuid],
                        },
                        {
                            "key": "source_name",
                            "values": ["MISP"],
                        },
                    ],
                    "filterGroups": [],
                }
            },
        )
        return len(result["data"]["externalReferences"]["edges"]) > 0

    @staticmethod
    def _compute_completion_percentage(
        bundle_size: int, remaining_objects_count: int
    ) -> int:
        """Compute event processing completion percentage.

        Args:
            bundle_size: Total number of objects in the event bundle
            remaining_objects_count: Number of objects left to process

        Returns:
            Integer completion percentage capped at 100.
        """
        return min(
            100,
            int(((bundle_size - remaining_objects_count) / max(1, bundle_size)) * 100),
        )

    def _process_bundle_in_batch(
        self,
        event: "EventRestSearchListItem",
        bundle_objects: "list[stix2.v21._STIXBase21]",
        author: "stix2.Identity",
        markings: "list[stix2.MarkingDefinition]",
        attribute_filter: int | None = None,
    ) -> ProcessingOutcome:
        """Process a bundle of STIX objects in a batch.

        Args:
            event: The MISP event being processed
            bundle_objects: list of STIX objects to process
            author: Author of the event
            markings: Markings of the event
            attribute_filter: Attribute timestamp threshold applied to build the
                bundle, None if the attributes were not filtered

        Returns:
            ProcessingOutcome.BUFFERING if the connector queue is full and
            processing was interrupted mid-event (caller should stop the event
            loop and resume on the next scheduler run).
            ProcessingOutcome.COMPLETED when all chunks were sent successfully.
        """
        bundle_size = len(bundle_objects)
        partial_checkpoint = self._get_partial_checkpoint(event)
        remaining_objects_count = (
            min(partial_checkpoint["remaining_objects_count"], bundle_size)
            if partial_checkpoint
            else bundle_size
        )
        object_index = bundle_size - remaining_objects_count
        # `remaining_objects_count` moves forward when objects are added to the
        # batch, `unsent_objects_count` only once they are sent: the difference
        # is buffered in the batch processor. Only the latter is saved in state.
        unsent_objects_count = remaining_objects_count
        batch_chunk_size = self.config.misp.batch_count

        for i in range(
            object_index,
            bundle_size,
            batch_chunk_size,
        ):
            bundle_objects_chunk = bundle_objects[i : i + batch_chunk_size]
            sized_subchunks = self.batch_processor.split_items_to_fit_size_limit(
                items=bundle_objects_chunk,
                batch_size_limit=self.config.misp.batch_size_limit,
                additional_overhead_items=[author, *markings],
            )

            for subchunk in sized_subchunks:
                if (
                    not self.work_manager.check_connector_run_and_terminate()
                    and self.work_manager.check_connector_buffering()
                ):
                    # Clear the current batch to avoid processing duplicated items
                    # during the next run.
                    self.batch_processor.clear_current_batch()
                    self.logger.info(
                        "Connector is buffering, this event will be processed in "
                        "the next scheduler process",
                        {
                            "prefix": LOG_PREFIX,
                            "event_id": event.Event.id,
                            "event_uuid": event.Event.uuid,
                        },
                    )
                    # Save the event date to restart from the current one in the
                    # next process.
                    self._save_event_checkpoint(
                        event, unsent_objects_count, attribute_filter
                    )

                    return ProcessingOutcome.BUFFERING

                # Compute completion before this subchunk so the work name
                # matches any flush triggered while adding this subchunk.
                completion_before_subchunk = self._compute_completion_percentage(
                    bundle_size, remaining_objects_count
                )

                now = datetime.now(tz=timezone.utc)
                self.batch_processor.work_name_template = (
                    f"MISP run @ {now.isoformat(timespec='seconds')}"
                    f" - Event # {event.Event.id}"
                    f" - Completion {completion_before_subchunk}%"
                )

                if self._check_and_add_entities_to_batch(subchunk, author, markings):
                    # The flush sent every object before this subchunk.
                    unsent_objects_count = remaining_objects_count
                    self._save_event_checkpoint(
                        event, unsent_objects_count, attribute_filter
                    )

                remaining_objects_count = max(
                    0, remaining_objects_count - len(subchunk)
                )

        # Ensure final flush displays completion at 100% for this event.
        now = datetime.now(tz=timezone.utc)
        self.batch_processor.work_name_template = (
            f"MISP run @ {now.isoformat(timespec='seconds')}"
            f" - Event # {event.Event.id}"
            " - Completion 100%"
        )

        # Flush any remaining items and Update the final state
        self._flush_batch_processor()
        self._save_event_checkpoint(event, 0, attribute_filter)

        return ProcessingOutcome.COMPLETED

    def process_events(self) -> None:
        """Fetch, convert and send MISP events."""

        try:
            initial_state = self.helper.get_state() or {}
            self.logger.info(
                "Retrieved state",
                {"prefix": LOG_PREFIX, "initial_state": initial_state},
            )

            self.logger.info("Starting MISP full ingestion...", {"prefix": LOG_PREFIX})

            now = datetime.now(tz=timezone.utc)
            self.helper.metric.inc("run_count")
            self.helper.metric.state("running")

            if last_event := initial_state.get("last_event_date"):
                last_event_date = datetime.fromisoformat(last_event)
                self.logger.info(
                    "Current state of the connector:",
                    {
                        "prefix": LOG_PREFIX,
                        "last_event": last_event,
                    },
                )
            else:
                last_event_date = self.config.misp.import_from_date or now - timedelta(
                    days=10
                )
                self.logger.info(
                    "Connector has never run", {"last_event_date": last_event_date}
                )

            self._run_start_date = last_event_date
            self._run_max_event_datetime = None
            self._run_handled_max_event_datetime = None
            self._run_handled_max_event_id = None
            if self._events_in_id_order_with_timestamp() and initial_state.get(
                "remaining_objects_in_id_order"
            ):
                # Resuming: the events sent before the interruption count for
                # the checkpoint saved when the run completes.
                if initial_state.get("remaining_objects_max_event_date"):
                    self._run_max_event_datetime = datetime.fromisoformat(
                        initial_state["remaining_objects_max_event_date"]
                    )
                if initial_state.get("remaining_objects_handled_max_event_date"):
                    self._run_handled_max_event_datetime = datetime.fromisoformat(
                        initial_state["remaining_objects_handled_max_event_date"]
                    )
                    self._run_handled_max_event_id = initial_state.get(
                        "remaining_objects_handled_max_event_id"
                    )
            filter_params = {
                "date_field_filter": self.config.misp.date_filter_field,
                "date_value_filter": last_event_date,
                "datetime_attribute": self.config.misp.datetime_attribute,
                "keyword": self.config.misp.import_keyword,
                "included_tags": self.config.misp.import_tags,
                "excluded_tags": self.config.misp.import_tags_not,
                "included_org_creators": self.config.misp.import_creator_orgs,
                "excluded_org_creators": self.config.misp.import_creator_orgs_not,
                "enforce_warning_list": self.config.misp.enforce_warning_list,
                "with_attachments": self.config.misp.import_with_attachments,
                "limit": self.config.misp.search_limit,
            }

            # Attribute-level timestamp filtering (client-side only).
            # We separate the *filter threshold* (stable for the entire run)
            # from the *high-water mark* (updated per-event, persisted at end).
            attribute_ts_filtering = self.config.misp.attribute_timestamp_filtering
            since_attr_timestamp: int | None = None
            max_attr_timestamp_seen: int | None = None
            if attribute_ts_filtering:
                since_attr_timestamp = initial_state.get("last_attribute_timestamp")
                if since_attr_timestamp is not None:
                    self.logger.info(
                        "Attribute-level timestamp filtering enabled",
                        {
                            "prefix": LOG_PREFIX,
                            "last_attribute_timestamp": since_attr_timestamp,
                        },
                    )
                elif last_event:
                    # Connector was already running but attribute filtering was
                    # just enabled — use last_event_date as a reasonable fallback
                    # to avoid reprocessing all attributes from returned events.
                    since_attr_timestamp = int(last_event_date.timestamp())
                    self.logger.info(
                        "Attribute-level timestamp filtering enabled "
                        "(using last_event_date as initial fallback)",
                        {
                            "prefix": LOG_PREFIX,
                            "fallback_attribute_timestamp": since_attr_timestamp,
                        },
                    )
                else:
                    self.logger.info(
                        "Attribute-level timestamp filtering enabled "
                        "(first run, no filtering will be applied)",
                        {"prefix": LOG_PREFIX},
                    )

            self.logger.info(
                "Fetching MISP events with filters:",
                {"prefix": LOG_PREFIX, **filter_params},
            )

            max_event_datetime: datetime | None = self._run_max_event_datetime
            curr_event_date = (
                max_event_datetime.isoformat() if max_event_datetime else None
            )
            try:
                for event in self.client_api.search_events(**filter_params):
                    event_log_data = {
                        "prefix": LOG_PREFIX,
                        "event_id": event.Event.id,
                        "event_uuid": event.Event.uuid,
                    }

                    if not self._validate_event(event):
                        continue

                    # An event before the position of an interrupted run that
                    # passed validation changed since: it is sent again.
                    self._replayed_event_id = (
                        str(event.Event.id)
                        if self._is_handled_by_the_interrupted_run(
                            event, self.work_manager.get_state()
                        )
                        else None
                    )

                    # Keep the highest event datetime of the run: with
                    # `date_from` the events come in `Event.id` order, so the
                    # last event is not always the most recent one, and the
                    # checkpoint written after the loop must never move back.
                    event_datetime = self._get_event_datetime(event)
                    if (
                        max_event_datetime is None
                        or event_datetime > max_event_datetime
                    ):
                        max_event_datetime = event_datetime
                        curr_event_date = event_datetime.isoformat()
                        self._run_max_event_datetime = max_event_datetime
                    if self._replayed_event_id is None and (
                        self._run_handled_max_event_datetime is None
                        or event_datetime > self._run_handled_max_event_datetime
                    ):
                        self._run_handled_max_event_datetime = event_datetime
                        self._run_handled_max_event_id = str(event.Event.id)

                    # The bundle kept in memory after buffering belongs to the
                    # interrupted event only.
                    if self._current_bundle is not None and (
                        self._current_bundle[0] != event.Event.id
                        # The event changed since: build its bundle again.
                        or self._changed_since_its_checkpoint(
                            event, self._checkpoint_state(event)
                        )
                    ):
                        self._current_bundle = None

                    if self._current_bundle is None:
                        self.logger.info(
                            "MISP event found - Processing...", event_log_data
                        )

                        # Apply attribute-level timestamp filtering if enabled
                        # Track whether real attributes passed the filter for
                        # high-water mark calculation (fallback attributes must
                        # not regress the watermark).
                        filter_passed_count: int | None = None
                        attribute_filter: int | None = None
                        partial_checkpoint = self._get_partial_checkpoint(event)
                        if (
                            attribute_ts_filtering
                            and partial_checkpoint is not None
                            and "remaining_objects_attribute_filter"
                            in partial_checkpoint
                        ):
                            # Resume the event with the filter of the interrupted
                            # run: the saved position is only valid in the bundle
                            # built with it.
                            attribute_filter = partial_checkpoint[
                                "remaining_objects_attribute_filter"
                            ]
                        elif (
                            attribute_ts_filtering and since_attr_timestamp is not None
                        ):
                            if self._event_already_exists_in_opencti(event):
                                attribute_filter = int(since_attr_timestamp)
                            else:
                                self.logger.info(
                                    "Event not yet in OpenCTI, skipping "
                                    "attribute-level filtering to ingest "
                                    "all attributes",
                                    event_log_data,
                                )
                        if attribute_filter is not None:
                            before, after = self._filter_event_attributes_by_timestamp(
                                event, attribute_filter
                            )
                            filter_passed_count = after
                            self.logger.info(
                                "Attribute-level filtering applied",
                                {
                                    **event_log_data,
                                    "attributes_before_filter": before,
                                    "attributes_after_filter": after,
                                },
                            )

                        try:
                            author, markings, bundle_objects = self.converter.process(
                                event=event,
                                include_relationships=(
                                    len(event.Event.Attribute or [])
                                    + len(event.Event.Object or [])
                                )
                                # TODO: Add a configuration for the maximum number of attributes and objects
                                < 10000,
                            )
                        except ConverterError as err:
                            ErrorStore().record_error(
                                DataConversionError(
                                    f"MISP event {event.Event.id} cannot be "
                                    f"converted, skipped: {err}"
                                )
                            )
                            self.logger.warning(
                                "Error while converting MISP event, skipping it",
                                {**event_log_data, "error": str(err)},
                            )
                            continue
                        self._current_bundle = (
                            event.Event.id,
                            author,
                            markings,
                            bundle_objects,
                            filter_passed_count,
                            attribute_filter,
                        )
                    else:
                        self.logger.info(
                            "Resuming processing of MISP event...",
                            event_log_data,
                        )
                        (
                            _,
                            author,
                            markings,
                            bundle_objects,
                            filter_passed_count,
                            attribute_filter,
                        ) = self._current_bundle

                    self.logger.debug(
                        "Converted to STIX entities",
                        {
                            "prefix": LOG_PREFIX,
                            "entities_count": len(bundle_objects + markings + [author]),
                        },
                    )

                    outcome = self._process_bundle_in_batch(
                        event=event,
                        bundle_objects=bundle_objects,
                        author=author,
                        markings=markings,
                        attribute_filter=attribute_filter,
                    )
                    if outcome is ProcessingOutcome.BUFFERING:
                        break

                    # Update the high-water mark for attribute timestamps.
                    # Only advance the watermark when real attributes passed the
                    # filter (filter_passed_count > 0) or no filtering was applied
                    # (filter_passed_count is None).  When filter_passed_count == 0
                    # the event only contains a fallback attribute whose old
                    # timestamp must NOT regress the watermark.
                    if attribute_ts_filtering and filter_passed_count != 0:
                        cur_max = self._get_max_attribute_timestamp(event)
                        if cur_max > 0 and (
                            max_attr_timestamp_seen is None
                            or cur_max > max_attr_timestamp_seen
                        ):
                            max_attr_timestamp_seen = cur_max

                    self._current_bundle = None

                else:
                    # FOR-ELSE: The else block executes only if the loop is not
                    # broken, meaning all events have been processed. We then
                    # add 1 second to the last event date to avoid processing
                    # the same event again during the next run.
                    if attribute_ts_filtering and max_attr_timestamp_seen:
                        # Persist the attribute timestamp high-water mark.
                        # Add 1 to avoid reprocessing the last attribute.
                        self.work_manager.update_state(
                            state_update={
                                "last_attribute_timestamp": int(max_attr_timestamp_seen)
                                + 1
                            }
                        )
                        self.logger.info(
                            "Updated last_attribute_timestamp in state",
                            {
                                "prefix": LOG_PREFIX,
                                "last_attribute_timestamp": int(max_attr_timestamp_seen)
                                + 1,
                            },
                        )

                    if self._events_in_id_order_with_timestamp():
                        completed_state = self.work_manager.get_state()
                        if completed_state.get("remaining_objects_count"):
                            # The interrupted event was not returned again
                            # (deleted or moved out of the search in MISP).
                            self.logger.warning(
                                "Interrupted event not found again, dropping its checkpoint",
                                {
                                    "prefix": LOG_PREFIX,
                                    "event_id": completed_state.get(
                                        "remaining_objects_event_id"
                                    ),
                                    "remaining_objects_count": completed_state.get(
                                        "remaining_objects_count"
                                    ),
                                },
                            )
                        # The run is complete: its position is no longer used.
                        self.work_manager.update_state(
                            state_update={
                                "remaining_objects_count": 0,
                                "remaining_objects_in_id_order": False,
                                "remaining_objects_max_event_date": None,
                                "remaining_objects_handled_max_event_date": None,
                                "replayed_objects_count": 0,
                                "replayed_events": None,
                            }
                        )

                    if self.config.misp.datetime_attribute != "date":
                        # If the datetime attribute is not date, we need to update
                        # the last event date to avoid processing the same event again

                        if curr_event_date is None:
                            self.logger.debug(
                                "No event date found, skipping update of last event date",
                                {
                                    "prefix": LOG_PREFIX,
                                },
                            )
                            return None

                        last_event_date = curr_event_date
                        last_event_datetime = datetime.fromisoformat(last_event_date)
                        # Check if the last event date is not the same as the current time
                        if last_event_datetime != now:
                            # Add 1 second to the last event date to avoid processing the same event again
                            last_event_datetime += timedelta(seconds=1)
                            self.logger.debug(
                                "Updating last event date (add 1 second) to avoid processing the same event again",
                                {
                                    "prefix": LOG_PREFIX,
                                    "last_event_date": last_event_datetime.isoformat(),
                                },
                            )
                            new_state = {
                                "last_event_date": last_event_datetime.isoformat()
                            }
                            self.work_manager.update_state(state_update=new_state)

                        else:
                            self.logger.debug(
                                "Last event date is the same as the current time, skipping update of last event date",
                                {
                                    "prefix": LOG_PREFIX,
                                    "last_event_date": last_event_datetime.isoformat(),
                                },
                            )

            except Exception:
                # The checkpoint does not cover the objects still buffered:
                # drop them so that the next run sends them again, and let the
                # error fail the run.
                self.batch_processor.clear_current_batch()
                self._current_bundle = None
                raise

        except ConnectorError:
            raise
        except Exception as err:
            # Reported to OpenCTI as other.unknown, with the type of the error
            raise UnknownError(f"{type(err).__name__}: {err}") from err

    def process(self) -> list[dict[str, Any]]:
        """Connector main process to collect intelligence.

        Returns:
            The errors of the run in the pycti format, which pycti reports to
            OpenCTI: the errors handled during the run, then the error that
            stopped it, if any. Empty when nothing failed.

        """
        # A run starts with an empty store: the errors of the previous run are
        # not reported again
        ErrorStore().clear()
        error_flag = False
        error_message = None
        run_error: ConnectorError | None = None

        try:
            self.process_events()

        except ProviderApiError as err:
            self.logger.warning(
                "MISP request failed",
                {"prefix": LOG_PREFIX, "code": err.code, "error": str(err)},
            )
            self.helper.metric.inc("client_error_count")

            error_message = f"MISP client error: {err}"
            error_flag = True
            run_error = err

        except (KeyboardInterrupt, SystemExit):
            error_message = "Connector stopped due to user interrupt"
            self.logger.info(
                "Connector stopped due to user interrupt",
                {"prefix": LOG_PREFIX, "connector_name": self.helper.connect_name},
            )
            error_flag = True
            raise

        except MispWorkProcessingError as work_err:
            error_message = f"Work processing error: {work_err}"
            work_id = getattr(
                work_err, "work_id", self.work_manager.get_current_work_id()
            )
            self.logger.warning(
                "Work processing error",
                meta={
                    "prefix": LOG_PREFIX,
                    "error": str(work_err),
                    "work_id": work_id,
                },
            )
            error_flag = True
            run_error = work_err

        except ConnectorError as err:
            error_message = f"Unexpected error: {err}"
            self.logger.error(
                "Unexpected error",
                {"prefix": LOG_PREFIX, "error": str(err)},
            )
            error_flag = True
            run_error = err

        finally:
            self.helper.metric.state("idle")
            self.logger.info(
                "Connector stopped",
                {"prefix": LOG_PREFIX, "connector_name": self.helper.connect_name},
            )
            try:
                self.work_manager.process_all_remaining_works(
                    error_flag=error_flag, error_message=error_message
                )
                self.logger.info(
                    "All remaining works marked to process", {"prefix": LOG_PREFIX}
                )
            except Exception as cleanup_err:
                self.logger.error(
                    "Error during cleanup",
                    meta={"prefix": LOG_PREFIX, "error": str(cleanup_err)},
                )

        # The error that stopped the run comes last: pycti keeps the last error
        # of each code
        errors = ErrorStore().get_errors()
        if run_error is not None:
            errors.append(run_error)
        return [error.convert_to_pycti_format() for error in errors]

    def run(self) -> None:
        """
        Run the main process encapsulated in a scheduler
        It allows you to schedule the process to run at a certain intervals
        This specific scheduler from the pycti connector helper will also check the queue size of a connector
        If `CONNECTOR_QUEUE_THRESHOLD` is set, if the connector's queue size exceeds the queue threshold,
        the connector's main process will not run until the queue is ingested and reduced sufficiently,
        allowing it to restart during the next scheduler check. (default is 500MB)
        It requires the `duration_period` connector variable in ISO-8601 standard format
        Example: `CONNECTOR_DURATION_PERIOD=PT5M` => Will run the process every 5 minutes
        :return: None
        """
        self.helper.schedule_process(
            message_callback=self.process,
            duration_period=self.config.connector.duration_period.total_seconds(),
        )
