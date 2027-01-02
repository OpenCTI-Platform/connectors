"""Data processors for the 0DIN public disclosures and gated threat feed."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timezone
from typing import Any

from connector.client import OdinClient, ThreatFeedPage
from connector.converter import OdinConversionError, OdinConverter
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import (
    BaseDataProcessor,
    ConfigValidationError,
)
from connectors_sdk.models import OrganizationAuthor, TLPMarking


def _to_utc(value: datetime) -> datetime:
    """Return an aware UTC datetime."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class _OdinProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Shared setup for the 0DIN processors."""

    def _build_shared_objects(self) -> None:
        self.author = OrganizationAuthor(
            name="0DIN",
            description="0DIN by Mozilla GenAI vulnerability disclosure program",
        )
        self.tlp_marking = TLPMarking(level=self.settings.odin.tlp_level)
        self.converter = OdinConverter(
            author=self.author,
            tlp_marking=self.tlp_marking,
            base_url=self.settings.odin.api_url,
        )

    def _build_client(self, *, api_key: str | None) -> OdinClient:
        return OdinClient(
            base_url=self.settings.odin.api_url,
            api_key=api_key,
            logger=self.logger,
            page_size=self.settings.odin.page_size,
            max_pages=self.settings.odin.max_pages,
            timeout=self.settings.odin.request_timeout,
        )


class PublicDisclosuresProcessor(_OdinProcessor):
    """Import the public 0DIN STIX 2.1 disclosures bundle."""

    work_name = "0DIN public disclosures import"

    def post_init(self) -> None:
        """Build the client and the marking (author comes from the bundle)."""
        self._build_shared_objects()
        self.client = self._build_client(api_key=None)

    def collect(self) -> Generator[list[dict[str, Any]], None, None]:
        """Fetch pages of the public STIX disclosures bundle."""
        return self.client.iter_public_disclosures()

    def transform(
        self, pages: Generator[list[dict[str, Any]], None, None]
    ) -> Generator[list[Any], None, None]:
        """Pass through each STIX bundle page, adding the TLP marking.

        The source objects carry the 0DIN property-extension, source
        timestamps and deterministic STIX IDs, so they are sent as-is.
        """
        marking_id = self.tlp_marking.id
        for page in pages:
            author_obj: Any = None
            objects: list[dict[str, Any]] = []

            for obj in page:
                if (
                    not isinstance(obj, dict)
                    or not obj.get("id")
                    or not obj.get("type")
                ):
                    self.logger.warning(
                        "Skipping malformed public disclosure object",
                        meta={"object_type": type(obj).__name__},
                    )
                    continue
                marked = dict(obj)
                if marked.get("type") == "vulnerability" and not marked.get(
                    "description"
                ):
                    extensions = marked.get("extensions")
                    if isinstance(extensions, dict):
                        for extension in extensions.values():
                            if not isinstance(extension, dict):
                                continue
                            description = extension.get("detail") or extension.get(
                                "summary"
                            )
                            if description:
                                marked["description"] = description
                                break
                if (
                    marked.get("type") == "report"
                    and not marked.get("published")
                    and marked.get("created")
                ):
                    marked["published"] = marked["created"]
                marking_refs = list(marked.get("object_marking_refs") or [])
                if marking_id not in marking_refs:
                    marking_refs.append(marking_id)
                marked["object_marking_refs"] = marking_refs
                if marked.get("type") == "identity" and author_obj is None:
                    author_obj = marked
                else:
                    objects.append(marked)

            if author_obj is None and not objects:
                continue
            if author_obj is None:
                author_obj = self.author
            yield [author_obj, self.tlp_marking, *objects]


class ThreatFeedProcessor(_OdinProcessor):
    """Import the gated 0DIN JSON threat feed (reports and sample prompts)."""

    work_name = "0DIN threat feed import"

    def post_init(self) -> None:
        """Build the authenticated client, shared objects and converter."""
        api_key = self.settings.odin.api_key
        if api_key is None:
            raise ConfigValidationError(
                "ODIN_API_KEY is required to import the 0DIN threat feed"
            )
        self._build_shared_objects()
        self.client = self._build_client(api_key=api_key.get_secret_value())

    def _since(self) -> datetime:
        """Return the incremental sync lower bound."""
        if self.state.threat_feed_last_updated:
            return self.state.threat_feed_last_updated
        return self.settings.odin.import_since

    def collect(self) -> Generator[ThreatFeedPage, None, None]:
        """Fetch pages of threat feed reports since the last checkpoint."""
        return self.client.iter_threat_feed(since=self._since())

    def transform(
        self, pages: Generator[ThreatFeedPage, None, None]
    ) -> Generator[list[Any], None, None]:
        """Convert threat feed report pages and advance the checkpoint.

        The checkpoint only advances to a timestamp that precedes every report
        that failed validation or conversion in this run.
        """
        baseline = self.state.threat_feed_last_updated
        latest = baseline
        earliest_failure: datetime | None = None
        for page in pages:
            for failed_at in page.failed_timestamps:
                normalized = _to_utc(failed_at)
                if earliest_failure is None or normalized < earliest_failure:
                    earliest_failure = normalized
            stix_objects: list[Any] = []
            for report in page.reports:
                timestamp = report.updated_at or report.disclosed_at
                try:
                    converted = self.converter.convert_threat_feed_report(report)
                except OdinConversionError as err:
                    self.logger.warning(
                        "Failed to convert threat feed report, skipping it",
                        meta={
                            "uuid": getattr(report, "uuid", "unknown"),
                            "error": str(err),
                        },
                    )
                    if timestamp is not None:
                        normalized = _to_utc(timestamp)
                        if earliest_failure is None or normalized < earliest_failure:
                            earliest_failure = normalized
                    continue
                stix_objects.extend(converted)
                if timestamp is not None:
                    normalized = _to_utc(timestamp)
                    if latest is None or normalized > latest:
                        latest = normalized

            if stix_objects:
                yield [self.author, self.tlp_marking, *stix_objects]

        if (
            earliest_failure is not None
            and latest is not None
            and latest >= earliest_failure
        ):
            latest = baseline
        self.state.threat_feed_last_updated = latest
