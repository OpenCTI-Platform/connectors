"""Import the ThreatMon alarms (External API) as Incidents or Case-Incidents.

The alarms are read with a change cursor on `/v1/vulnerabilities`:

1. Each run starts at the saved `lastUpdateDate` minus the lookback (30 min):
   ThreatMon indexes alarm changes 1 to 6 minutes late and not in order. The
   re-read alarms are harmless (stable IDs) and the unchanged ones are not
   re-sent (in-memory fingerprint per alarm code).
2. Pages follow the keyset `(lastUpdateDate, alarmCode)` of the last row:
   `lastUpdateStartDate=<exact lastUpdateDate>&afterAlarmCode=<code>`. This
   catches new alarms, status changes and alarms approved late (with an
   older code), which an `afterAlarmCode`-only cursor misses.
3. The saved cursor only moves forward, and only after the page was sent.
4. When the page budget is reached, the position is saved as `resume`: the
   next run continues from it without the lookback, so a burst (e.g. a bulk
   status change) does not make every run re-read the same window.
"""

from __future__ import annotations

from collections import Counter, OrderedDict
from collections.abc import Generator
from datetime import datetime, timezone
from typing import Any

from connector.converters.alarms import (
    AlarmConverter,
    AlarmOptions,
    alarm_code,
    severity_rank,
)
from connector.converters.indicators import parse_time
from connector.data_processors.indicators_processor import threatmon_author
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from connectors_sdk.models import BaseIdentifiedEntity
from threatmon_client import ThreatMonExternalClient

FINGERPRINT_CACHE_MAX = 100_000


def iso(value: datetime) -> str:
    """The date format the External API accepts (`2026-11-08T07:53:00.544477Z`)."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def position_of(alarm: dict[str, Any]) -> tuple[datetime, int, str] | None:
    """The keyset position `(lastUpdateDate, alarmCode, raw date)` of an alarm."""
    code = alarm_code(alarm)
    raw = alarm.get("lastUpdateDate")
    updated = parse_time(raw)
    if code is None or updated is None:
        return None
    return updated, code, str(raw)


class AlarmsProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Import the alarms changed since the last run."""

    work_name = "ThreatMon alarms"

    def __init__(self, client: ThreatMonExternalClient | None = None) -> None:
        """Build the processor (the client can be injected for tests)."""
        super().__init__()
        self._client = client
        self.fingerprints: OrderedDict[int, str] = OrderedDict()

    def post_init(self) -> None:
        """Build the client and the converter."""
        config = self.settings.threatmon
        if self._client is None:
            self._client = ThreatMonExternalClient(
                base_url=str(config.external_api_url),
                api_key=config.external_api_key.get_secret_value(),
                customer_name=config.customer_name,
            )
        self.client = self._client
        self.converter = AlarmConverter(
            author=threatmon_author(),
            options=AlarmOptions(
                as_case=config.alarms_as == "case",
                tlp_level=config.alarms_tlp_level,
                alarm_url=config.alarm_url,
                max_observables=config.alarms_max_observables,
            ),
        )
        self.min_rank = severity_rank(config.alarms_min_severity)
        self.categories = {
            c.strip().lower() for c in config.alarms_categories if c.strip()
        }
        self.statuses = {_letters(s) for s in config.alarms_statuses if s.strip()}

    def collect(self) -> Generator[list[dict[str, Any]], None, None]:
        """Read the changed alarms, page by page (the cursor moves after each send)."""
        config = self.settings.threatmon
        if self.state.alarms is None:
            self.state.alarms = {}
        cursor = self.state.alarms
        if not cursor.get("updated"):
            cursor["updated"] = iso(config.alarms_import_from)
            cursor["code"] = None

        resume = cursor.get("resume")
        if resume and resume.get("updated"):
            query_date, query_code = resume["updated"], resume.get("code")
        else:
            start = parse_time(cursor["updated"]) - config.alarms_lookback
            query_date, query_code = iso(start), None
        current = (parse_time(query_date), query_code if query_code is not None else -1)

        pages = 0
        while True:
            if pages >= config.alarms_max_pages_per_run:
                cursor["resume"] = {"updated": query_date, "code": query_code}
                self.logger.info(
                    "Alarm page budget reached, the next run continues from here",
                    meta={"max_pages": config.alarms_max_pages_per_run},
                )
                return
            rows = self.client.get_alarms_page(query_date, query_code)
            pages += 1
            if not rows:
                break

            yield rows

            # The page was sent: move the cursors forward.
            positions = [p for p in (position_of(row) for row in rows) if p]
            if not positions:
                break
            newest = max(positions)
            saved = parse_time(cursor["updated"]), cursor.get("code") or -1
            if (newest[0], newest[1]) > saved:
                cursor["updated"], cursor["code"] = newest[2], newest[1]
            # Saved now, not only at the end of the run: a killed container
            # (OOM, restart) keeps the progress of the pages already sent.
            self.state.save()
            last = position_of(rows[-1]) or newest
            if (last[0], last[1]) <= current:
                break  # no progress: stop instead of looping on the same page
            current = (last[0], last[1])
            query_date, query_code = last[2], last[1]
        cursor["resume"] = None

    def transform(
        self, pages: Generator[list[dict[str, Any]], None, None]
    ) -> Generator[list[BaseIdentifiedEntity], None, None]:
        """Convert each page of alarms (one bundle per page)."""
        stats: Counter[str] = Counter()
        try:
            for rows in pages:
                objects: dict[str, BaseIdentifiedEntity] = {}
                sent: list[tuple[int, str]] = []
                for alarm in rows:
                    stats["read"] += 1
                    reason = self._filtered(alarm)
                    if reason:
                        stats[f"skipped: {reason}"] += 1
                        continue
                    try:
                        result = self.converter.convert(alarm)
                    except Exception as err:  # one bad alarm must not stop the import
                        stats["failed"] += 1
                        self.logger.warning(
                            "Failed to convert a ThreatMon alarm, skipping it",
                            meta={
                                "alarm_code": alarm.get("alarmCode"),
                                "error": str(err),
                            },
                        )
                        continue
                    if result.skipped:
                        stats[f"skipped: {result.skipped}"] += 1
                        continue
                    code = alarm_code(alarm)
                    if self.fingerprints.get(code) == result.fingerprint:
                        stats["unchanged"] += 1
                        continue
                    for obj in result.objects:
                        objects.setdefault(obj.id, obj)
                    sent.append((code, result.fingerprint))
                    stats["sent"] += 1
                yield [self.converter.author, *objects.values()] if objects else []
                # Reached only after the bundle was sent.
                for code, fingerprint in sent:
                    self.fingerprints[code] = fingerprint
                    self.fingerprints.move_to_end(code)
                while len(self.fingerprints) > FINGERPRINT_CACHE_MAX:
                    self.fingerprints.popitem(last=False)
        finally:
            self.logger.info(
                "ThreatMon alarms run summary", meta={"stats": dict(stats)}
            )

    def _filtered(self, alarm: dict[str, Any]) -> str | None:
        """Why the alarm is not imported, or None."""
        if severity_rank(alarm.get("severity")) < self.min_rank:
            return "below the minimum severity"
        if self.categories:
            values = {
                str(alarm.get(key) or "").strip().lower()
                for key in ("category", "subCategory")
            }
            if not values & self.categories:
                return "category not selected"
        if self.statuses and _letters(alarm.get("status")) not in self.statuses:
            return "status not selected"
        return None


def _letters(value: Any) -> str:
    """Compare statuses letters-only (`InProgress` == `In Progress`)."""
    return "".join(ch for ch in str(value or "").lower() if ch.isalpha())
