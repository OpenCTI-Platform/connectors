"""Behaviour shared by the offensive.agency processors."""

from collections.abc import Callable, Generator, Iterable
from datetime import date
from typing import Protocol

from connector.converter_to_stix import ConverterToStix, build_author, build_marking
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from connectors_sdk.exceptions.error import UseCaseError
from connectors_sdk.models import BaseIdentifiedObject
from offensive_agency_client import OffensiveAgencyClient
from offensive_agency_client.models import Agent, Level, Page


class Record(Protocol):
    """A host or a domain name: anything observed on a day."""

    @property
    def last_seen(self) -> date: ...


class OffensiveAgencyProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Base of the hosts and domain names processors."""

    def post_init(self) -> None:
        """Build the API client, the author and the marking."""
        self.client = OffensiveAgencyClient()
        self.author = build_author()
        self.marking = build_marking()

    def _since(self, checkpoint: str | None) -> date:
        """First day to fetch: the checkpoint day, or the start date on a first run."""
        if checkpoint:
            return date.fromisoformat(checkpoint)
        return self.settings.offensive_agency.import_start_date.date()

    def _level_filter(self) -> Level | None:
        """API level filter: 'probable' as minimum keeps every level."""
        min_level = self.settings.offensive_agency.min_level
        return "confirmed" if min_level == "confirmed" else None

    def _converter(self, agents: list[Agent]) -> ConverterToStix:
        return ConverterToStix(
            author=self.author,
            marking=self.marking,
            agents=agents,
            min_level=self.settings.offensive_agency.min_level,
            indicator_validity=self.settings.offensive_agency.indicator_validity,
        )

    def _bundles(
        self,
        pages: Iterable[Page],
        convert: Callable[[Record], list[BaseIdentifiedObject]],
        describe: Callable[[Record], str],
        save_checkpoint: Callable[[str], None],
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Convert each page into a bundle, then save the checkpoint.

        A record that fails to convert is skipped, and the checkpoint stops at its
        last observation day, so that the next run fetches it again.

        Args:
            pages: The pages of records returned by the client.
            convert: Converts one record, raising `UseCaseError` on failure.
            describe: Names a record in the logs.
            save_checkpoint: Stores the checkpoint day in the state.

        Yields:
            The objects of one page, with the author and the marking.
        """
        ref_day: date | None = None
        failed_since: date | None = None
        for page in pages:
            objects: list[BaseIdentifiedObject] = []
            for record in page.data:
                try:
                    objects.extend(convert(record))
                except UseCaseError as err:
                    self.logger.warning(
                        "Record skipped, conversion failed",
                        meta={"record": describe(record), "error": str(err)},
                    )
                    failed_since = min(
                        failed_since or record.last_seen, record.last_seen
                    )
            ref_day = page.meta.ref_day
            if objects:
                yield self._bundle(objects)
        if ref_day is None:
            return
        if failed_since and failed_since < ref_day:
            self.logger.warning(
                "Checkpoint held back to retry the records that failed",
                meta={
                    "checkpoint": failed_since.isoformat(),
                    "ref_day": ref_day.isoformat(),
                },
            )
            ref_day = failed_since
        save_checkpoint(ref_day.isoformat())

    def _bundle(
        self, objects: list[BaseIdentifiedObject]
    ) -> list[BaseIdentifiedObject]:
        """Prepend the author and the marking, and drop duplicate objects."""
        unique = {obj.id: obj for obj in [self.author, self.marking, *objects]}
        return list(unique.values())
