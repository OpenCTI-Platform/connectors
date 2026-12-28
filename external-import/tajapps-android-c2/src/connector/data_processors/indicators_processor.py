"""Import the indicators of the feed: free, or in real time with an API key."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Generator, Iterable
from datetime import datetime, timezone
from typing import Any, Literal

from connector.converter import StixConverter
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import ApiForbiddenError, ApiUnauthorizedError, BaseDataProcessor
from connectors_sdk.models import BaseIdentifiedObject
from pydantic import ValidationError
from tajapps_client import (
    FeedIndicator,
    FreeFeedClient,
    InvalidCursorError,
    RealTimeClient,
)

# Indicators per bundle for the free feed (the real-time API has pages of 500).
BATCH_SIZE = 500


class IndicatorsProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Fetch what changed in the feed and convert it to STIX."""

    work_name = "TajApps Android C2 Feed"

    def post_init(self) -> None:
        """Build the converter and the client of the feed to use."""
        self.options = self.settings.tajapps_android_c2
        self.converter = StixConverter(
            create_observables=self.options.create_observables
        )
        self.free_feed_client: FreeFeedClient | None = None
        self.real_time_client: RealTimeClient | None = None
        if self.options.api_key:
            self.real_time_client = RealTimeClient(
                base_url=str(self.options.api_base_url),
                api_key=self.options.api_key.get_secret_value(),
            )
            self.logger.info("API key set: using the real-time feed")
        else:
            self.free_feed_client = FreeFeedClient(str(self.options.free_feed_url))
            self.logger.info(
                "No API key set: using the free feed, which is 7 days delayed. "
                "Real-time feed: https://tajapps.com/feed/"
            )

    # ------------------------------------------------------------------ collect

    def collect(self) -> Generator[list[FeedIndicator], None, None]:
        """Yield what changed since the previous run, in batches."""
        selection = self._selection()
        if self.state.selection != selection:
            if self.state.selection:
                self.logger.info("Settings changed: importing the feed again")
            self.state.selection = selection
            self.state.free_feed_checkpoint = None
            self.state.live_cursor = None
            self.state.historical_cursor = None

        if self.real_time_client:
            yield from self._collect_real_time(self.real_time_client)
        elif self.free_feed_client:
            yield from self._collect_free_feed(self.free_feed_client)

    def _selection(self) -> str:
        """Identify the source and the filters. The API key itself is not part of it."""
        parts = [
            str(
                self.options.api_base_url
                if self.options.api_key
                else self.options.free_feed_url
            ),
            f"observables={self.options.create_observables}",
            *sorted(self.options.indicator_classes),
            *sorted(self.options.target_countries),
        ]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()[:16]

    def _collect_free_feed(
        self, client: FreeFeedClient
    ) -> Generator[list[FeedIndicator], None, None]:
        """The free feed is one file: keep the rows that changed since the last run."""
        feed = client.get_feed()
        checkpoint = self.state.free_feed_checkpoint
        if checkpoint and feed.generated_at <= checkpoint:
            self.logger.info("The free feed has not changed since the last run")
            return

        if checkpoint:
            rows = self._newer(feed.rows, "updated_at", checkpoint)
            withdrawn = self._newer(feed.withdrawn, "withdrawn_at", checkpoint)
        else:
            rows = self._newer(feed.rows, "public_at", self.options.import_since)
            withdrawn = [] if self._never_ran() else feed.withdrawn

        indicators = [
            *self._parse(rows, FeedIndicator.from_free_feed),
            *self._parse(withdrawn, FeedIndicator.from_free_feed_withdrawal),
        ]
        indicators = [i for i in indicators if self._is_selected(i)]
        self.logger.info(
            "Free feed fetched",
            meta={"in_feed": len(feed.rows), "to_import": len(indicators)},
        )
        for start in range(0, len(indicators), BATCH_SIZE):
            yield indicators[start : start + BATCH_SIZE]
        self.state.free_feed_checkpoint = feed.generated_at

    def _never_ran(self) -> bool:
        """On the very first run nothing was imported, so there is nothing to withdraw.

        After a change of settings the feed is imported again from the start date, but
        the indicators of the previous runs are still in the platform: withdrawals count.
        """
        return self.state.last_run is None

    def _newer(
        self, rows: list[dict[str, Any]], key: str, since: datetime
    ) -> list[dict[str, Any]]:
        """Keep the rows whose date is after `since`, or that have no date.

        A row with a date that cannot be read is skipped, with a warning.
        """
        newer = []
        for row in rows:
            try:
                if not row.get(key) or _date(row[key]) > since:
                    newer.append(row)
            except (TypeError, ValueError) as err:
                self.logger.warning(
                    "Indicator skipped: unexpected date",
                    meta={"value": row.get("value"), "field": key, "error": str(err)},
                )
        return newer

    def _is_selected(self, indicator: FeedIndicator) -> bool:
        """Apply the filters to the free feed (the real-time API applies them itself)."""
        if indicator.indicator_class not in self.options.indicator_classes:
            return False
        if indicator.status == "withdrawn" or not self.options.target_countries:
            return True
        return bool(set(indicator.countries) & set(self.options.target_countries))

    def _collect_real_time(
        self, client: RealTimeClient
    ) -> Generator[list[FeedIndicator], None, None]:
        """The API gives the changes of each of its two collections, page by page."""
        try:
            self.state.live_cursor = yield from self._collect_collection(
                client, "live", self.state.live_cursor
            )
            self.state.historical_cursor = yield from self._collect_collection(
                client, "historical", self.state.historical_cursor
            )
        except (ApiUnauthorizedError, ApiForbiddenError):
            self.logger.error(
                "The API key was refused: check it and the state of the subscription. "
                "To use the free feed, remove the key",
            )
            raise

    def _collect_collection(
        self,
        client: RealTimeClient,
        collection: Literal["live", "historical"],
        cursor: str | None,
    ) -> Generator[list[FeedIndicator], None, str | None]:
        """Yield the pages of one collection and return the cursor for the next run."""
        while True:
            try:
                page = client.get_page(
                    collection,
                    since=self.options.import_since,
                    cursor=cursor,
                    indicator_classes=self.options.indicator_classes,
                    countries=self.options.target_countries,
                )
            except InvalidCursorError:
                self.logger.warning(
                    "The API refused the saved cursor: importing the collection again",
                    meta={"collection": collection},
                )
                cursor = None
                continue
            indicators = self._parse(page.rows, FeedIndicator.from_real_time)
            if self._never_ran():
                indicators = [i for i in indicators if i.status != "withdrawn"]
            self.logger.info(
                "Page of the real-time feed fetched",
                meta={"collection": collection, "to_import": len(indicators)},
            )
            yield indicators
            cursor = page.next_cursor or page.resume_cursor or cursor
            if not page.next_cursor:
                return cursor

    def _parse(
        self,
        rows: Iterable[dict[str, Any]],
        parser: Callable[[dict[str, Any]], FeedIndicator],
    ) -> list[FeedIndicator]:
        """Read the rows. One that is not understood is skipped, with a warning."""
        indicators = []
        for row in rows:
            try:
                indicators.append(parser(row))
            except (KeyError, TypeError, ValidationError) as err:
                self.logger.warning(
                    "Indicator skipped: unexpected format",
                    meta={"value": row.get("value"), "error": str(err)},
                )
        return indicators

    # ---------------------------------------------------------------- transform

    def transform(
        self, data: Iterable[list[FeedIndicator]]
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Convert each batch to one bundle."""
        for indicators in data:
            objects: dict[str, BaseIdentifiedObject] = {}
            for indicator in indicators:
                try:
                    converted = self.converter.convert(indicator)
                except ValueError as err:
                    self.logger.warning(
                        "Indicator skipped: conversion failed",
                        meta={"value": indicator.value, "error": str(err)},
                    )
                    continue
                for stix_object in converted:
                    # The same IP address or APK can come from several indicators:
                    # keep the version with the highest score.
                    known = objects.get(stix_object.id)
                    if known is None or _score(stix_object) > _score(known):
                        objects[stix_object.id] = stix_object
            if objects:
                yield [*self.converter.common_objects, *objects.values()]


def _score(stix_object: BaseIdentifiedObject) -> int:
    value = getattr(stix_object, "score", None)
    return -1 if value is None else value


def _date(value: str) -> datetime:
    """Read a date of the free feed."""
    date = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return date if date.tzinfo else date.replace(tzinfo=timezone.utc)
