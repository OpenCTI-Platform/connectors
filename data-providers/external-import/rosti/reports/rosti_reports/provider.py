"""Rösti (rosti.dev API v2) reports as a StixDataProvider.

Polling rules (shared by every provider):

- a poll is all or nothing: it pages until the result set is exhausted, or
  raises; the caller then keeps its cursor and runs the whole poll again;
- the next cursor is the time the poll started minus POLL_OVERLAP, which
  absorbs clock drift, indexing lag and the one-second resolution of the
  ``timestamp`` filter; ids seen again are harmless;
- the listing pages by an opaque token (``meta.next_cursor``), so it needs no
  sort for completeness; it is still sorted on the report date (``date``),
  which does not change when a report is updated: the API offers no sort on
  the id, and a sort on ``last_updated`` would move a report updated during
  the poll if the token were an offset;
- ids are returned once per poll.
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Self

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator
from stix2 import Bundle
from stix2.v21.base import _STIXBase21

from rosti_reports.client import RostiReportsClient
from rosti_reports.models import RostiReport
from rosti_reports.settings import RostiReportsSettings
from rosti_reports.transform import (
    AttackPatternsCreator,
    CampaignsCreator,
    CoursesOfActionCreator,
    DomainNamesCreator,
    EmailAddressesCreator,
    FilesCreator,
    IndicatorCreator,
    IntrusionSetsCreator,
    IPv4AddressesCreator,
    IPv6AddressesCreator,
    MutexesCreator,
    ReportCreator,
    UrlsCreator,
    VulnerabilitiesCreator,
    link_domain_name_to_ipv4_addr,
    link_domain_name_to_ipv6_addr,
    link_indicator_to_domain_name,
    link_indicator_to_email_addr,
    link_indicator_to_file,
    link_indicator_to_ipv4_addr,
    link_indicator_to_ipv6_addr,
    link_indicator_to_mutex,
    link_indicator_to_url,
    link_objects_to_report,
)

POLL_OVERLAP = timedelta(minutes=5)
DEFAULT_LOOKBACK = timedelta(days=30)
PAGE_SIZE = 1000  # maximum of GET /reports and GET /reports/{id}/iocs
SORT = "date"
TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _as_utc(moment: datetime) -> datetime:
    """A date without time zone is taken as UTC."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


class RostiReportsDataProvider(StixDataProvider[RostiReport, RostiReportsSettings]):
    def __init__(
        self,
        client: RostiReportsClient,
        start_date: datetime | None = None,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.client = client
        self.start_date = start_date
        self.now = now

    @classmethod
    def get_settings_type(cls) -> type[RostiReportsSettings]:
        return RostiReportsSettings

    @classmethod
    def from_settings(cls, config: RostiReportsSettings) -> Self:
        client = RostiReportsClient.connect(
            api_key=config.api_key.get_secret_value(),
            base_url=str(config.api_base_url),
        )
        return cls(client=client, start_date=config.reports_start_date)

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        """Ids of the reports created or updated after ``cursor``; raise on any error."""
        poll_start = self.now()
        since = _as_utc(cursor or self.start_date or poll_start - DEFAULT_LOOKBACK)
        timestamp = since.astimezone(UTC).strftime(TIMESTAMP_FORMAT)

        ids: dict[str, None] = {}  # ordered set
        page_cursor: str | None = None
        while True:
            page = self.client.list_reports(
                timestamp=timestamp, sort=SORT, limit=PAGE_SIZE, cursor=page_cursor
            )
            ids.update(dict.fromkeys(page.ids))
            if not page.ids or page.next_cursor is None:
                break
            page_cursor = page.next_cursor

        return PollResult(ids=list(ids), next_cursor=poll_start - POLL_OVERLAP)

    def extract(self, id: str) -> RostiReport:
        """Details of one report, all its IOCs and its YARA rules; raise on any error.

        As in the connector, the IOCs are only requested when the report counts
        some, and the YARA rules when it counts some and no note hides them.
        """
        record = self.client.get_report(id)
        report = RostiReport.model_validate(record)
        iocs = self._all_iocs(id) if report.count.iocs > 0 else []
        yara_rules = (
            self.client.get_report_yara_rules(id)
            if report.count.yara_rules > 0 and not report.hide_yara
            else []
        )
        return RostiReport.model_validate({**record, "iocs": iocs, "yara_rules": yara_rules})

    def _all_iocs(self, report_id: str) -> list[dict[str, Any]]:
        iocs: list[dict[str, Any]] = []
        page_cursor: str | None = None
        while True:
            page = self.client.list_report_iocs(report_id, limit=PAGE_SIZE, cursor=page_cursor)
            iocs.extend(page.records)
            if not page.records or page.next_cursor is None:
                return iocs
            page_cursor = page.next_cursor

    @property
    def name(self) -> str:
        return "Rösti reports"

    def get_object_creators(self) -> list[StixObjectCreator[RostiReport, _STIXBase21]]:
        return [
            ReportCreator(),
            IndicatorCreator(),
            IPv4AddressesCreator(),
            IPv6AddressesCreator(),
            DomainNamesCreator(),
            UrlsCreator(),
            EmailAddressesCreator(),
            MutexesCreator(),
            FilesCreator(),
            AttackPatternsCreator(),
            CoursesOfActionCreator(),
            IntrusionSetsCreator(),
            CampaignsCreator(),
            VulnerabilitiesCreator(),
        ]

    def add_relationships(self, data: RostiReport, bundle: Bundle) -> Bundle:
        relationships = [
            *link_indicator_to_ipv4_addr(data, bundle),
            *link_indicator_to_ipv6_addr(data, bundle),
            *link_indicator_to_domain_name(data, bundle),
            *link_indicator_to_url(data, bundle),
            *link_indicator_to_email_addr(data, bundle),
            *link_indicator_to_mutex(data, bundle),
            *link_indicator_to_file(data, bundle),
            *link_domain_name_to_ipv4_addr(data, bundle),
            *link_domain_name_to_ipv6_addr(data, bundle),
        ]
        linked = Bundle(objects=[*bundle.get("objects", []), *relationships])
        reports = link_objects_to_report(data, linked)
        others = [obj for obj in linked.get("objects", []) if obj["type"] != "report"]
        return Bundle(objects=[*reports, *others])
