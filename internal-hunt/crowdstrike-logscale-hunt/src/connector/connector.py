"""The CrowdStrike LogScale hunt connector.

Receives the hunts of OpenCTI, searches Falcon Next-Gen SIEM or a LogScale
cluster, and reports. What is common to every hunt connector is in the SDK: see
`connectors_sdk.connectors.internal_hunt`.
"""

from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlencode

from connector import queries
from connector.client import LogScaleClient, QueryResult
from connector.settings import ConnectorSettings
from connector.sigma_backend import HuntLogScaleBackend
from connectors_sdk import InternalHuntConnector
from connectors_sdk.connectors.internal_hunt.deadline import HuntSearch
from connectors_sdk.connectors.internal_hunt.exceptions import HuntError
from connectors_sdk.connectors.internal_hunt.models import (
    HuntExample,
    HuntFinding,
    summarize_event,
)
from connectors_sdk.connectors.internal_hunt.sigma import SigmaTranslator
from pycti import OpenCTIConnectorHelper
from sigma.pipelines.crowdstrike import (
    crowdstrike_falcon_pipeline,
    crowdstrike_fdr_pipeline,
)
from sigma.processing.pipeline import ProcessingPipeline

PIPELINES = {
    "crowdstrike_falcon": crowdstrike_falcon_pipeline,
    "crowdstrike_fdr": crowdstrike_fdr_pipeline,
    "none": ProcessingPipeline,
}
# What tells an analyst what happened, Falcon sensor then third-party logs.
SUMMARY_FIELDS = [
    "#event_simpleName",
    "event.action",
    "ImageFileName",
    "CommandLine",
    "ParentBaseFileName",
    "TargetFileName",
    "process.name",
    "process.command_line",
    "file.name",
    "UserName",
    "user.name",
    "DomainName",
    "dns.question.name",
    "url.full",
    "LocalAddressIP4",
    "RemoteAddressIP4",
    "RemoteAddressIP6",
    "RemotePort",
    "source.ip",
    "destination.ip",
    "destination.port",
    "MD5HashData",
    "SHA256HashData",
]


class LogScaleHuntConnector(InternalHuntConnector):
    """Searches Falcon Next-Gen SIEM or LogScale for the hunts OpenCTI sends."""

    query_language = "logscale"

    def __init__(
        self,
        settings: ConnectorSettings,
        helper: OpenCTIConnectorHelper,
        client: LogScaleClient | None = None,
    ):
        self.config = settings.crowdstrike_logscale_hunt
        super().__init__(helper, self.config.retention_days)
        self.client = client or LogScaleClient(self.config)
        self._sigma = SigmaTranslator(
            HuntLogScaleBackend,
            PIPELINES[self.config.sigma_pipeline],
            self.config.sigma_mapping,
        )

    @property
    def index(self) -> str:
        return self.config.repository

    def fields_of(self, kind: str) -> list[str]:
        return self.config.fields_of(kind)

    def translate_sigma(self, content: str) -> str:
        return self._sigma.translate(content)

    def _query(self, query: str, search: HuntSearch) -> QueryResult:
        period = search.period
        return self.client.query(query, period.start, period.end, search.start_query())

    def search_values(
        self, kind: str, values: list[str], search: HuntSearch
    ) -> Iterator[tuple[str, HuntFinding]]:
        fields = self.fields_of(kind)
        refused = [value for value in values if not queries.is_searchable(value)]
        if refused:
            values = [value for value in values if value not in refused]
        if not values:
            return
        limit = search.limits.events_per_query
        result = self._query(
            queries.values_summary(
                kind, fields, values, self.config.host_fields, limit
            ),
            search,
        )
        # LogScale does not say that it left rows out: a full answer may lack some values.
        full = len(result.rows) >= limit
        if full and len(values) > 1:
            middle = len(values) // 2
            yield from self.search_values(kind, values[:middle], search)
            yield from self.search_values(kind, values[middle:], search)
            return
        findings: dict[str, list[tuple[str, HuntFinding]]] = {}
        for value in values:
            query = queries.values_filter(kind, fields, [value])
            finding = HuntFinding(query=query, link=self._link(query, search))
            finding.incomplete = _incomplete(result, full, limit)
            # Two values of the hunt may be the same one, written differently.
            findings.setdefault(queries.normalize(kind, value), []).append(
                (value, finding)
            )
        for row in result.rows:
            matched = {
                queries.normalize(kind, row[name])
                for name in map(queries.matched_field, range(len(fields)))
                if row.get(name)
            }
            for key in matched:
                for _, finding in findings.get(key, []):
                    _add_row(finding, row)
        for same in findings.values():
            yield from same

    def search_rule(self, query: str, search: HuntSearch) -> HuntFinding:
        # First as it was approved, which also gives the latest events.
        result = self._query(query, search)
        finding = HuntFinding(link=self._link(query, search))
        limit = search.limits.events_per_query
        rows = result.rows
        if result.is_aggregate:
            # Each row is a result of the rule, not an event. `count()` answers 0 with a row.
            rows = [row for row in rows if _has_content(row)]
            for row in rows:
                finding.add(1, self._host_of(row))
            finding.incomplete = _incomplete(result, len(rows) >= limit, limit)
        elif rows:
            # Then counted: LogScale only returns the latest events.
            counted = self._query(
                queries.rule_summary(query, self.config.host_fields, limit), search
            )
            for row in counted.rows:
                _add_row(finding, row)
            finding.incomplete = _incomplete(counted, len(counted.rows) >= limit, limit)
            if not finding.events_count:
                raise HuntError("LogScale found events but could not count them.")
        else:
            finding.incomplete = _incomplete(result, False, limit)
        finding.examples = self._examples(rows, search)
        return finding

    def find_examples(self, finding: HuntFinding, search: HuntSearch) -> None:
        if finding.query:
            result = self._query(
                queries.latest(finding.query, search.limits.examples_per_item), search
            )
            finding.examples = self._examples(result.rows, search)

    def _examples(
        self, rows: list[dict[str, Any]], search: HuntSearch
    ) -> list[HuntExample]:
        rows = sorted(
            rows, key=lambda row: _number(row.get("@timestamp")), reverse=True
        )
        return [
            HuntExample(
                timestamp=_date(row.get("@timestamp")),
                host=self._host_of(row),
                index=str(row.get("#repo") or self.config.repository),
                event_id=str(row.get("@id") or ""),
                summary=summarize_event(row, SUMMARY_FIELDS)
                or summarize_event(row, [name for name in row if name[0] not in "@#"]),
            )
            for row in rows[: search.limits.examples_per_item]
        ]

    def _host_of(self, row: dict[str, Any]) -> str | None:
        return next(
            (str(row[name]) for name in self.config.host_fields if row.get(name)), None
        )

    def _link(self, query: str, search: HuntSearch) -> str | None:
        """A link to the query in LogScale. The format of the Falcon console is not documented."""
        if self.config.deployment != "logscale":
            return None
        parameters = {
            "query": query,
            "live": "false",
            "start": int(search.period.start.timestamp() * 1000),
            "end": int(search.period.end.timestamp() * 1000),
        }
        repository = quote(self.config.repository, safe="")
        base = str(self.config.base_url).rstrip("/")
        return f"{base}/{repository}/search?{urlencode(parameters, quote_via=quote)}"


def _incomplete(result: QueryResult, full: bool, limit: int) -> str | None:
    """Why a search did not read everything, or None."""
    if full:
        return f"The search stopped at {limit} results."
    if result.warnings:
        return f"LogScale: {'; '.join(result.warnings)}"[:500]
    return None


def _number(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _date(value: Any) -> datetime | None:
    milliseconds = _number(value)
    if not milliseconds:
        return None
    return datetime.fromtimestamp(milliseconds / 1000, tz=timezone.utc)


def _add_row(finding: HuntFinding, row: dict[str, Any]) -> None:
    finding.add(
        int(_number(row.get(queries.EVENTS))),
        row.get(queries.HOST) or None,
        _date(row.get(queries.FIRST)),
        _date(row.get(queries.LAST)),
    )


def _has_content(row: dict[str, Any]) -> bool:
    """Whether a row of an aggregate says something was found: not only empty or zero values."""
    return any(
        value not in (None, "", []) and str(value).strip() not in ("0", "0.0")
        for value in row.values()
    )
