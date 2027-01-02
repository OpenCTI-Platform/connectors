"""Import the ThreatMon IOC feed (TAXII 2.1) as OpenCTI indicators.

Each run reads every selected collection from its own cursor:

1. A crawl starts at `added_after` and follows the server `next` cursor
   page by page. The cursor of a page is committed (and the state saved)
   only after the page was sent to OpenCTI, so an interrupted run, even a
   killed container, resumes from the last sent page.
2. When a crawl ends, the next one starts at the server time (HTTP `Date`)
   of its first page minus the lookback. ThreatMon publishes some objects
   with timestamps ahead of the server clock, so object dates are never used.
3. One run reads at most `max_pages_per_run` pages, shared by the
   collections. Unfinished crawls go first in the next run, then the
   collection completed the longest ago. A backlog larger than the budget
   can delay the other collections for a few runs.
4. The same IOC version read twice (another collection, the lookback) is
   sent once, and an older version read after a newer one is not sent,
   thanks to an in-memory cache of the last version sent per indicator.
   After a restart a version may be sent again: pycti IDs make that a
   harmless update.
"""

from __future__ import annotations

from collections import Counter, OrderedDict
from collections.abc import Generator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from connector.converters import (
    ConversionOptions,
    ConversionResult,
    IndicatorConverter,
    UnsupportedIndicatorError,
)
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor, ProviderApiUnknownError
from connectors_sdk.client.exceptions import ApiClientError
from connectors_sdk.models import (
    BaseIdentifiedEntity,
    ExternalReference,
    OrganizationAuthor,
)
from threatmon_client import (
    COLLECTIONS,
    TaxiiPage,
    ThreatMonAuthError,
    ThreatMonTaxiiClient,
    from_taxii_time,
    to_taxii_time,
)

# Bound of the in-memory fingerprint cache (about 100 bytes per entry).
SEEN_CACHE_MAX_ENTRIES = 300_000


class CollectionsFailedError(ProviderApiUnknownError):
    """One or more collections could not be read. The others were imported.

    Reported to OpenCTI as `api.unknown` (ERROR: the next run retries them).
    """


def threatmon_author() -> OrganizationAuthor:
    """The ThreatMon identity, author of every imported object."""
    return OrganizationAuthor(
        name="ThreatMon",
        description="ThreatMon is a threat intelligence, digital risk protection "
        "and external attack surface management platform.",
        external_references=[
            ExternalReference(source_name="ThreatMon", url="https://threatmon.io")
        ],
    )


@dataclass
class SeenEntry:
    """The last version of an indicator sent to OpenCTI."""

    revision: datetime | None
    fingerprint: str
    expires_at: datetime


class SeenCache:
    """The last version sent of each indicator, kept for a limited time.

    Keyed by the OpenCTI indicator ID, so that a version read again (another
    collection, the lookback) is not re-sent, an older version read after a
    newer one does not overwrite it, and an IOC that changes back to an earlier
    state (A, B, then A again) is still sent.
    """

    def __init__(self, max_entries: int = SEEN_CACHE_MAX_ENTRIES) -> None:
        """Build an empty cache."""
        self._entries: OrderedDict[str, SeenEntry] = OrderedDict()
        self._max_entries = max_entries

    def __len__(self) -> int:
        """The number of cached indicators."""
        return len(self._entries)

    def verdict(
        self, key: str, revision: datetime | None, fingerprint: str
    ) -> str | None:
        """Why this version must not be sent (`duplicate`, `stale`), else None."""
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.fingerprint == fingerprint:
            return "duplicate"
        if revision is not None and entry.revision is not None:
            if revision < entry.revision:
                return "stale"
        return None

    def add(
        self,
        key: str,
        revision: datetime | None,
        fingerprint: str,
        expires_at: datetime,
    ) -> None:
        """Remember the version sent for `key` until `expires_at`."""
        self._entries[key] = SeenEntry(revision, fingerprint, expires_at)
        self._entries.move_to_end(key)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def prune(self, now: datetime) -> None:
        """Forget the expired entries."""
        for key in [k for k, e in self._entries.items() if e.expires_at <= now]:
            del self._entries[key]


class IndicatorsProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Import the indicators of the ThreatMon TAXII collections."""

    work_name = "ThreatMon IOC feed"

    def __init__(self, client: ThreatMonTaxiiClient | None = None) -> None:
        """Build the processor (the client can be injected for tests)."""
        super().__init__()
        self._client = client
        self.seen = SeenCache()

    def post_init(self) -> None:
        """Build the client, the author and the converter."""
        config = self.settings.threatmon
        if self._client is None:
            self._client = ThreatMonTaxiiClient(
                api_root=str(config.taxii_url),
                api_key=config.ioc_api_key.get_secret_value(),
                username=config.taxii_username,
            )
        self.client = self._client
        self.author = threatmon_author()
        self.converter = IndicatorConverter(
            author=self.author,
            options=ConversionOptions(
                min_score=config.min_score,
                create_observables=config.create_observables,
                create_locations=config.create_locations,
                tlp_level=config.tlp_level,
            ),
        )
        self.collections = self._resolve_collections(config.collections)

    def _resolve_collections(self, selected: list[str]) -> list[tuple[str, str]]:
        """The (title, ID) pairs to read: every collection when none is selected."""
        if not selected:
            return list(COLLECTIONS.items())
        by_id = {cid: title for title, cid in COLLECTIONS.items()}
        by_title = {title.lower(): cid for title, cid in COLLECTIONS.items()}
        result: list[tuple[str, str]] = []
        for value in selected:
            value = value.strip()
            if value in by_id:
                result.append((by_id[value], value))
            elif value.lower() in by_title:
                cid = by_title[value.lower()]
                result.append((by_id[cid], cid))
            else:
                # A collection ThreatMon added later: read it by ID.
                result.append((value, value))
        return list(dict.fromkeys(result))

    def _crawl_order(self, cursors: dict[str, dict[str, Any]]) -> list[tuple[str, str]]:
        """Unfinished crawls first, then the collection completed the longest ago."""

        def priority(item: tuple[str, str]) -> tuple[int, str]:
            cursor = cursors.get(item[1]) or {}
            return (
                0 if cursor.get("next") else 1,
                cursor.get("last_completed_at") or "",
            )

        return sorted(self.collections, key=priority)

    def collect(self) -> Generator[tuple[str, TaxiiPage], None, None]:
        """Read the collections page by page.

        The cursor of a page is updated after the page is consumed (sent), so
        the state saved after an error never skips an unsent page.

        Raises:
            ThreatMonAuthError: If the key is rejected.
            CollectionsFailedError: At the end, if a collection failed. The other
                collections are read first.
        """
        config = self.settings.threatmon
        now = datetime.now(timezone.utc)
        if self.state.taxii_collections is None:
            self.state.taxii_collections = {}
        cursors = self.state.taxii_collections
        first_added_after = to_taxii_time(config.import_from)
        pages = 0
        failures: list[str] = []
        self.seen.prune(now)

        for title, collection_id in self._crawl_order(cursors):
            cursor = cursors.setdefault(collection_id, {})
            cursor.setdefault("added_after", first_added_after)
            cursor_reset = False
            while pages < config.max_pages_per_run:
                try:
                    page = self.client.get_objects_page(
                        collection_id, cursor["added_after"], cursor.get("next")
                    )
                except ThreatMonAuthError:
                    raise
                except ApiClientError as err:
                    status = getattr(err, "status_code", None)
                    if (
                        cursor.get("next")
                        and status in (400, 404, 422)
                        and not cursor_reset
                    ):
                        # The server no longer accepts the saved cursor: restart
                        # this crawl from its checkpoint (pycti IDs dedupe).
                        self.logger.warning(
                            "ThreatMon rejected the saved TAXII cursor, restarting the crawl",
                            meta={"collection": title, "status": status},
                        )
                        cursor["next"] = None
                        cursor["crawl_started_at"] = None
                        cursor_reset = True
                        continue
                    self.logger.error(
                        "Failed to read a ThreatMon collection, skipping it for this run",
                        meta={"collection": title, "status": status, "error": str(err)},
                    )
                    failures.append(f"{title}: {err}")
                    break
                pages += 1
                if not cursor.get("crawl_started_at"):
                    cursor["crawl_started_at"] = to_taxii_time(page.server_time or now)

                yield title, page

                # The page was sent: commit its position.
                if page.more and page.next:
                    cursor["next"] = page.next
                    # Saved per page: a killed container keeps its progress.
                    self.state.save()
                    continue
                started = from_taxii_time(cursor["crawl_started_at"])
                new_added_after = max(
                    started - config.lookback, from_taxii_time(cursor["added_after"])
                )
                cursor.update(
                    {
                        "added_after": to_taxii_time(new_added_after),
                        "next": None,
                        "crawl_started_at": None,
                        "last_completed_at": to_taxii_time(started),
                    }
                )
                self.state.save()
                break
            else:
                self.logger.info(
                    "Page budget reached, the next run continues this collection",
                    meta={
                        "collection": title,
                        "max_pages_per_run": config.max_pages_per_run,
                    },
                )

        if failures:
            raise CollectionsFailedError("; ".join(failures))

    def transform(
        self, pages: Generator[tuple[str, TaxiiPage], None, None]
    ) -> Generator[list[BaseIdentifiedEntity], None, None]:
        """Convert each page to OpenCTI objects (one bundle per page)."""
        stats: Counter[str] = Counter()
        unsupported_samples: list[str] = []
        lookback = self.settings.threatmon.lookback
        period = self.settings.connector.duration_period
        try:
            for title, page in pages:
                now = datetime.now(timezone.utc)
                expires_at = now + lookback + 2 * period + timedelta(hours=1)
                # The version to send of each indicator of this page: the
                # same indicator can appear twice (an IOC listed with two
                # types or ports, a version read again in one page).
                chosen: dict[str, ConversionResult] = {}
                for stix_object in page.objects:
                    stats["read"] += 1
                    try:
                        result = self.converter.convert(stix_object, now)
                    except UnsupportedIndicatorError as err:
                        stats["unsupported"] += 1
                        if len(unsupported_samples) < 5:
                            unsupported_samples.append(
                                f"{err}: {stix_object.get('name')}"
                            )
                        continue
                    except Exception as err:  # one bad object must not stop the feed
                        stats["failed"] += 1
                        self.logger.warning(
                            "Failed to convert a ThreatMon indicator, skipping it",
                            meta={
                                "collection": title,
                                "id": stix_object.get("id"),
                                "error": str(err),
                            },
                        )
                        continue
                    if result.skipped:
                        stats[f"skipped: {result.skipped}"] += 1
                        continue
                    key = result.key or result.fingerprint or ""
                    verdict = self.seen.verdict(
                        key, result.revision, result.fingerprint or ""
                    )
                    if verdict:
                        stats[f"{verdict}s"] += 1
                        continue
                    previous = chosen.get(key)
                    if previous is not None:
                        if _older(result, previous):
                            stats["stales"] += 1
                            continue
                        stats["replaced in page"] += 1
                    chosen[key] = result
                objects: dict[str, BaseIdentifiedEntity] = {}
                for result in chosen.values():
                    for obj in result.objects:
                        objects.setdefault(obj.id, obj)
                stats["sent"] += len(chosen)
                # An empty page is yielded too: the page must be consumed so
                # that its cursor is committed (`send` skips empty lists).
                yield [self.author, *objects.values()] if objects else []
                # Reached only after the bundle was sent: remember what was
                # sent (only the versions whose objects were in the bundle).
                for key, result in chosen.items():
                    self.seen.add(
                        key, result.revision, result.fingerprint or "", expires_at
                    )
        finally:
            self.logger.info(
                "ThreatMon IOC feed run summary",
                meta={
                    "stats": dict(stats),
                    "unsupported_samples": unsupported_samples,
                    "cached_fingerprints": len(self.seen),
                },
            )


def _older(result: ConversionResult, other: ConversionResult) -> bool:
    """True if `result` is a strictly older TAXII version than `other`."""
    if result.revision is None or other.revision is None:
        return False
    return result.revision < other.revision
