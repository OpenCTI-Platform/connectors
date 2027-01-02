"""Processor that imports one type of RST threat object."""

from collections.abc import Generator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from connector.converter_to_stix import ConversionError, ConverterToStix
from connector.opencti_reader import OpenCTIReader
from connector.operations import raise_confidence, to_operations
from connector.reconcile import (
    OpenCTIEntity,
    Plan,
    Policy,
    Resolution,
    build_plan,
    names_of,
    needs_catalogue,
)
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from pycti import OpenCTIConnectorHelper
from rst_threat_library_client import ThreatLibraryClient
from rst_threat_library_client.models import (
    RstCampaign,
    RstIntrusionSet,
    RstMalware,
    RstThreatObject,
    RstTool,
)

# Model used to validate the items of each object type.
THREAT_OBJECT_MODELS: dict[str, type[RstThreatObject]] = {
    "intrusion-sets": RstIntrusionSet,
    "malware": RstMalware,
    "tools": RstTool,
    "campaigns": RstCampaign,
}

# Changed objects are checked for merges and splits on every run. The whole
# catalogue is checked at this interval, to find duplicates created since then
# by other sources and changes that OpenCTI refused before.
FULL_CHECK_INTERVAL = timedelta(days=1)

_BEGINNING = datetime.min.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class ImportBatch:
    """RST objects sent in one bundle.

    ``resolution`` holds the merges and alias removals to apply before the objects
    are imported. ``outranked`` are the entities that get the confidence of the
    connector user after the import, by name of the RST object that updates them.
    """

    items: Sequence[RstThreatObject]
    resolution: Resolution | None = None
    outranked: Mapping[str, Sequence[OpenCTIEntity]] = field(default_factory=dict)


class ThreatObjectProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Import one object type (intrusion-sets, malware, tools or campaigns).

    There is one processor per type. So each type has its own work in OpenCTI
    and its own checkpoint in the state.
    """

    def __init__(self, object_type: str) -> None:
        """Initialize the processor.

        Args:
            object_type: Path of the RST object type, for example ``malware``.
        """
        self.object_type = object_type
        self.model = THREAT_OBJECT_MODELS[object_type]
        self.checkpoint_field = f"{object_type.replace('-', '_')}_last_modified"
        self.work_name = f"RST Threat Library [{object_type}]"
        self.reader: OpenCTIReader | None = None
        self._newest: datetime | None = None
        self._max_confidence = 0

    def inject_dependencies(
        self,
        settings: ConnectorSettings,
        helper: OpenCTIConnectorHelper,
        state: ConnectorState,
    ) -> None:
        """Keep a read-only access to OpenCTI, only if ``merge_split`` is enabled."""
        super().inject_dependencies(settings, helper, state)
        if not settings.rst_threat_library.merge_split:
            return
        if helper.queue_protocol != "amqp":
            # Only the AMQP protocol can keep a bundle in one piece.
            self.logger.warning(
                "merge_split is ignored: remove CONNECTOR_QUEUE_PROTOCOL to use amqp",
                meta={"queue_protocol": helper.queue_protocol},
            )
            return
        self.reader = OpenCTIReader(helper)

    def post_init(self) -> None:
        """Build the client, the author, the marking and the converter once."""
        config = self.settings.rst_threat_library
        self.client = ThreatLibraryClient(
            base_url=str(config.baseurl),
            api_key=config.apikey.get_secret_value(),
            auth_header=config.auth_header,
            timeout=config.timeout,
            max_retries=config.retry,
            ssl_verify=config.ssl_verify,
            page_size=config.page_size,
            proxy=config.proxy,
        )
        self.author = OrganizationAuthor(
            name="RST Cloud",
            description="Threat Intelligence Company https://www.rstcloud.com",
        )
        self.marking = TLPMarking(level=self.settings.connector.tlp_level)
        self.converter = ConverterToStix(
            author=self.author, marking=self.marking, labels=config.sync_labels
        )

    def _since(self) -> datetime:
        """Return the date to import from. No date means the whole catalogue."""
        return (
            getattr(self.state, self.checkpoint_field)
            or self.state.legacy_cursor(self.object_type)
            or self.settings.rst_threat_library.import_since
            or _BEGINNING
        )

    def _fetch(self, since: datetime) -> Generator[list[RstThreatObject], None, None]:
        yield from self.client.iter_threat_objects(
            self.object_type, self.model, since=since
        )

    def collect(self) -> Generator[ImportBatch, None, None]:
        """Fetch the objects modified since the checkpoint.

        On the first run there is no checkpoint, so ``import_since`` is used.
        API errors are not caught here. The run fails and nothing is saved.
        """
        self._newest = None
        if self.reader:
            yield from self._collect_reconciled(self.reader)
            return
        for page in self._fetch(self._since()):
            self._track(page)
            yield ImportBatch(page)

    def _collect_reconciled(
        self, reader: OpenCTIReader
    ) -> Generator[ImportBatch, None, None]:
        """Compare with OpenCTI first, then fetch what is needed to fix the names."""
        since = self._since()
        now = datetime.now(timezone.utc)
        last_check = self.state.last_full_check.get(self.object_type)
        full_check = last_check is None or now - last_check >= FULL_CHECK_INTERVAL

        fetched = self._fetch_all(_BEGINNING if full_check else since)
        # The newest object of the last run is fetched again. It was checked then.
        new = [item for item in fetched if item.modified > since]
        entities = self._find(reader, fetched if full_check else new)
        if not full_check and needs_catalogue(new, entities):
            full_check = True
            fetched = self._fetch_all(_BEGINNING)
            entities = self._find(reader, fetched)

        changed = [item for item in fetched if item.modified >= since]
        self._track(changed)
        catalogue = {item.name: item for item in fetched}
        plan = Plan()
        if entities:
            # Without a full check there is no conflict, so nothing to merge or split.
            # The plan only tells which entities need a higher confidence.
            plan = build_plan(
                catalogue.values() if full_check else new,
                entities,
                self._policy(reader),
            )
        self._log_plan(plan)

        held_before = set(self.state.held_back.get(self.object_type, []))
        involved: set[str] = set()
        for resolution in plan.resolutions():
            involved |= resolution.names
            yield ImportBatch(
                items=[
                    catalogue[name]
                    for name in sorted(resolution.names - plan.held_back)
                ],
                resolution=resolution,
                outranked={
                    name: plan.outranked[name]
                    for name in sorted(resolution.names & plan.outranked.keys())
                },
            )

        to_import = {item.name: item for item in changed}
        held = set(plan.held_back)
        if full_check:
            # Objects held back before, and not anymore.
            for name in held_before - held:
                if name in catalogue:
                    to_import[name] = catalogue[name]
        else:
            # Only the new objects were checked in this run.
            held = held_before - {item.name for item in new}
        size = self.settings.rst_threat_library.page_size
        outranked = sorted(plan.outranked.keys() - involved - held)
        for start in range(0, len(outranked), size):
            names = outranked[start : start + size]
            yield ImportBatch(
                items=[catalogue[name] for name in names],
                outranked={name: plan.outranked[name] for name in names},
            )

        done = involved | held | set(outranked)
        remaining = [item for name, item in to_import.items() if name not in done]
        for start in range(0, len(remaining), size):
            yield ImportBatch(remaining[start : start + size])

        # Reached only after everything was sent. The SDK saves the state.
        self.state.held_back = {
            **self.state.held_back,
            self.object_type: sorted(held),
        }
        if full_check:
            self.state.last_full_check = {
                **self.state.last_full_check,
                self.object_type: now,
            }

    def _fetch_all(self, since: datetime) -> list[RstThreatObject]:
        return [item for page in self._fetch(since) for item in page]

    def _find(
        self, reader: OpenCTIReader, items: Sequence[RstThreatObject]
    ) -> list[OpenCTIEntity]:
        """Return the OpenCTI entities that share a name with the objects."""
        if not items:
            return []
        names = (name for item in items for name in names_of(item).values())
        return reader.find(self.object_type, names)

    def _policy(self, reader: OpenCTIReader) -> Policy:
        config = self.settings.rst_threat_library
        self._max_confidence = reader.max_confidence(self.object_type)
        return Policy(
            max_confidence=self._max_confidence,
            exclude_labels=frozenset(config.reconcile_exclude_labels),
            allowed_authors=frozenset(config.reconcile_allow_created_by),
        )

    def _track(self, items: Iterable[RstThreatObject]) -> None:
        """Remember the newest ``modified`` date of the changed objects."""
        for item in items:
            if self._newest is None or item.modified > self._newest:
                self._newest = item.modified

    def _log_plan(self, plan: Plan) -> None:
        for merge in plan.merges:
            self.logger.info(
                "Merging duplicates",
                meta={
                    "object_type": self.object_type,
                    "target": merge.target.name,
                    "target_id": merge.target.id,
                    "sources": [f"{s.name} ({s.id})" for s in merge.sources],
                },
            )
        for removal in plan.removals:
            self.logger.info(
                "Splitting entity",
                meta={
                    "object_type": self.object_type,
                    "entity": removal.entity.name,
                    "entity_id": removal.entity.id,
                    "removed_aliases": list(removal.aliases),
                    "new_name": removal.new_name,
                },
            )
        for name, reason in plan.skipped:
            self.logger.warning(
                "Merge or split skipped, entity is protected",
                meta={
                    "object_type": self.object_type,
                    "entity": name,
                    "reason": reason,
                },
            )

    def transform(
        self, batches: Generator[ImportBatch, None, None]
    ) -> Generator[list[Any], None, None]:
        """Convert each batch into one bundle.

        The checkpoint moves to the newest ``modified`` date of the run, only if
        every object was converted. It is set after the last bundle is sent. If
        the run fails before, nothing is saved by the SDK.

        With ``merge_split``, an object that was not converted is held back, so the
        next full check tries it again even if it is older than the checkpoint.

        Args:
            batches: Batches returned by ``collect()``.

        Yields:
            The operations, the author, the marking and the converted objects.
        """
        failed: set[str] = set()
        for batch in batches:
            operations = (
                to_operations(batch.resolution, self.object_type)
                if batch.resolution
                else []
            )
            objects: list[Any] = []
            for item in batch.items:
                try:
                    objects.append(self.converter.to_sdk_model(item))
                except ConversionError:
                    failed.add(item.name)
                    self.logger.warning(
                        "Skipping object that failed to convert",
                        meta={"object_type": self.object_type, "name": item.name},
                    )
            confidence = [
                raise_confidence(
                    entity,
                    self.object_type,
                    self._max_confidence,
                    self.author,
                    self.marking,
                )
                for name, entities in batch.outranked.items()
                if name not in failed
                for entity in entities
            ]
            if objects or operations:
                yield [
                    *operations,
                    self.author,
                    self.marking,
                    *objects,
                    *confidence,
                ]

        if self.reader and failed:
            held = failed.union(self.state.held_back.get(self.object_type, []))
            self.state.held_back = {
                **self.state.held_back,
                self.object_type: sorted(held),
            }
        if self._newest and not failed:
            setattr(self.state, self.checkpoint_field, self._newest)
            self.state.drop_legacy(self.object_type)

    def send(
        self, bundle_objects: list[Any] | Generator[list[Any], None, None]
    ) -> None:
        """Send the bundles. A bundle with operations is kept in one piece.

        A normal bundle is split, and its objects are imported in parallel. With
        ``no_split`` one worker processes the items one by one, in the order of the
        list. So the operations are applied before the objects are imported.
        """
        if isinstance(bundle_objects, list):
            bundle_objects = (chunk for chunk in [bundle_objects])
        for chunk in bundle_objects:
            has_operation = any(
                isinstance(item, dict) and "opencti_operation" in item for item in chunk
            )
            kwargs = {"no_split": True} if has_operation else {}
            self.work_manager.send(chunk, self.work_name, **kwargs)
